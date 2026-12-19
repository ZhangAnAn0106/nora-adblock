//! r122 第二批 Rust 化：看护与守护生命周期，不再解析 service.sh /
//! adblock.sh 大脚本。覆盖 service.sh 常驻看护主体（单例锁、ENABLED
//! 门、守护拉起/验活/退避/崩溃熔断、cloud 自动更新调度、minute tick、
//! iprev guard/boot 调度、面板预热、日志节流）与 adblock.sh 的
//! ensure / ensure-all / start / stop / force-stop / restart /
//! force-restart / minute-tick / daemon-shield(+later)。
//!
//! 集成约定（父级在 main.rs 接线，本文件不改其它文件）：
//!   mod watchdog;
//!   "watchdog" => watchdog::watchdog_cmd(&args[2..]),
//!   "ensure" => watchdog::ensure_cmd(),
//!   "ensure-all" => watchdog::ensure_all_cmd(),
//!   "start" => watchdog::start_cmd(),
//!   "stop" => watchdog::stop_cmd(),
//!   "force-stop" => watchdog::force_stop_cmd(),
//!   "restart" => watchdog::restart_cmd(false),
//!   "force-restart" => watchdog::restart_cmd(true),
//!   "minute-tick" => watchdog::minute_tick_cmd(),
//!   "daemon-shield" => watchdog::daemon_shield_cmd(),
//!   "daemon-shield-later" => watchdog::daemon_shield_later_cmd(),
//! watchdog 入口须先经 `--detach --` 拉起（setsid + 0/1/2=/dev/null +
//! 关全部非 CLOEXEC 继承 fd 含管理器管道 fd>=10），与 service.sh
//! trampoline 同口径；本文件内部 spawn 的长驻/后台任务一律再走
//! `--detach` 或 fork+setsid+关 fd，绝不占拉起方管道。
//! watchdog_cmd 参数：[--moddir <dir>] [--data <dir>] [--listdir <dir>]
//! [MODDIR]；缺省按 NORA_MODDIR / 自身 exe 位置 /
//! /data/adb/modules/nora_adblock 推导，DATA/LISTDIR 按
//! NORA_DATA_DIR/NORA_ADBLOCK_DIR、NORA_LIST_DIR 覆盖（与 hot/panel 同）。
//!
//! iprev-guard / iprev-boot / iprev-tick / iprev-off / iprev-ensure /
//! mode-converge / ipblk-status-refresh 已走本 exe ipblk 本体
//! （self-exec，不再回调 adblock.sh/ipblk.sh）。
//! 仍回调 shell 的清单（既有分工，全部 detached 或有界同步、
//! 失败记日志不假成功）：
//!   - adblock.sh update-rules：cloud 下载编排本体（调度判定在此）。
//!   - adblock.sh root-mode：开机落 root_mode.state（官方信号捕获在此）。
//!   - customize-impl.sh：首次启动补装（.installed-vc 不一致时）。
//! daemon-run（守护退出记录 wrapper）与 ecom-guard（start 前商城
//! 保险丝）已迁本 exe 子命令（entry.rs / legacy.rs），start /
//! force-restart 一律 self-exec，不再 spawn daemon-run.sh /
//! ecom-guard.sh。
//!   - panel.sh panel-data/panel-slow-refresh/app-labels-warm：面板预热
//!     （panel.sh 本身只是 exec 本二进制的薄入口）。
//!   - 本二进制 update-rules-bg 子命令：lists-ensure 补云名单触发
//!     （其内部再回调 update-rules）。
//! 状态/pid/锁文件格式与 shell 版逐字兼容：daemon.pid
//! "<pid> <starttime> <version>"、.service.lock/owner 与
//! .daemon-run.lock/owner "<pid> <epoch>"、.ensure.lock/owner 与
//! .daemon_start.lock/owner "<pid> <uptime>"、.restart.lock/{pid,at,
//! token}、config.lock/holder 与 .cloud_update.lock/holder
//! "<pid> <epoch> <token>"、.watchdog_backoff/.ensure_backoff/
//! .maintain-stop/.ensure_all/.lists_ensure 等戳文件同格式。
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// ================= 上下文与路径 =================

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn moddir_resolve() -> PathBuf {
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

#[derive(Clone)]
struct Ctx {
    moddir: PathBuf,
    data: PathBuf,
    listdir: PathBuf,
    bin: PathBuf,
}

impl Ctx {
    fn new() -> Ctx {
        let moddir = moddir_resolve();
        Ctx::with_moddir(moddir)
    }
    fn with_moddir(moddir: PathBuf) -> Ctx {
        let data = env_path("NORA_DATA_DIR")
            .or_else(|| env_path("NORA_ADBLOCK_DIR"))
            .unwrap_or_else(|| moddir.join("data"));
        let listdir = env_path("NORA_LIST_DIR").unwrap_or_else(|| data.join("lists"));
        // r124: 根目录二进制缺失(impl 未跑/执行位丢失死锁)时回退 bin/
        let top = moddir.join("nora-adblockd");
        let bin = if top.is_file() {
            top
        } else {
            let alt = moddir.join("bin/nora-adblockd-arm64");
            if alt.is_file() { alt } else { top }
        };
        Ctx {
            moddir,
            data,
            listdir,
            bin,
        }
    }
    fn pidfile(&self) -> PathBuf {
        self.data.join("run/daemon.pid")
    }
    fn adblock_sh(&self) -> PathBuf {
        self.moddir.join("nora-adblockd")
    }
    /// 子进程 env：与 shell export 口径一致（DATA/LISTDIR/module.prop、
    /// PATH 补 ksu/magisk、TZ 换 POSIX 偏移串、NORA_DETACHED=1 防
    /// daemon-run/service 二次 detach）。
    fn child_envs(&self, extra: &[(String, String)]) -> Vec<(String, String)> {
        let mut envs: Vec<(String, String)> = vec![
            (
                "NORA_MODDIR".into(),
                self.moddir.to_string_lossy().into_owned(),
            ),
            (
                "NORA_DATA_DIR".into(),
                self.data.to_string_lossy().into_owned(),
            ),
            (
                "NORA_ADBLOCK_DIR".into(),
                self.data.to_string_lossy().into_owned(),
            ),
            (
                "NORA_LIST_DIR".into(),
                self.listdir.to_string_lossy().into_owned(),
            ),
            (
                "NORA_ADBLOCK_MODULE_PROP".into(),
                self.moddir
                    .join("module.prop")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ("NORA_DETACHED".into(), "1".into()),
            // r183/r184: vivo 临时 root 看护 settings 全失败真因是
            // 文件捕获 fd 标签 (见 run_settings_pipe), 非 env;
            // ANDROID_ROOT/DATA 是 app_process 标准值, 保留无害。
            ("ANDROID_ROOT".into(), "/system".into()),
            ("ANDROID_DATA".into(), "/data".into()),
        ];
        let path = std::env::var("PATH").unwrap_or_default();
        if !format!(":{path}:").contains(":/data/adb/ksu/bin:") {
            envs.push((
                "PATH".into(),
                format!("/data/adb/ksu/bin:/data/adb/magisk:/system/bin:/system/xbin:{path}"),
            ));
        }
        envs.push(("TZ".into(), tz_env_value()));
        for (k, v) in extra {
            envs.retain(|(ek, _)| ek != k);
            envs.push((k.clone(), v.clone()));
        }
        envs
    }
}

/// service/adblock 的 TZ POSIX 偏移映射（toybox date 解析不了 zone 名）。
fn tz_posix(zone: &str) -> Option<&'static str> {
    Some(match zone {
        "Asia/Shanghai" | "Asia/Chongqing" | "Asia/Harbin" | "Asia/Urumqi" | "Asia/Taipei"
        | "Asia/Hong_Kong" | "Asia/Macau" | "Asia/Singapore" | "Asia/Kuala_Lumpur"
        | "Asia/Manila" | "Asia/Brunei" | "Asia/Makassar" | "Australia/Perth" => "CST-8",
        "Asia/Tokyo" | "Asia/Seoul" | "Asia/Pyongyang" | "Asia/Dili" | "Asia/Jayapura" => "JST-9",
        "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" | "Asia/Saigon"
        | "Asia/Phnom_Penh" | "Asia/Vientiane" => "ICT-7",
        "Asia/Kolkata" | "Asia/Calcutta" | "Asia/Colombo" => "IST-5:30",
        "Asia/Dhaka" => "BST-6",
        "Asia/Karachi" => "PKT-5",
        "Asia/Dubai" => "GST-4",
        "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" => "UTC0",
        _ => return None,
    })
}

fn tz_env_value() -> String {
    // 已是 POSIX 偏移串（如 CST-8）直接沿用；zone 名换偏移；否则
    // getprop 补，仍没有用 Asia/Shanghai 口径（service 同）。
    let cur = std::env::var("TZ").unwrap_or_default();
    if let Some(p) = tz_posix(&cur) {
        return p.to_string();
    }
    if !cur.is_empty()
        && cur
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-' | ':'))
        && !cur.contains('/')
    {
        return cur;
    }
    let zone = crate::tz::read_persist_timezone();
    if let Some(p) = tz_posix(&zone) {
        return p.to_string();
    }
    if !zone.is_empty() {
        return zone;
    }
    if !cur.is_empty() {
        return cur;
    }
    "CST-8".to_string()
}

// ================= 时间与小文件 =================

fn epoch() -> i64 {
    crate::sys::now_unix()
}
fn uptime() -> i64 {
    crate::sys::uptime_secs() as i64
}
fn read_lossy(p: &Path) -> String {
    std::fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}
fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
fn mtime_epoch(p: &Path) -> i64 {
    std::fs::metadata(p).map(|m| m.mtime()).unwrap_or(0)
}
fn write_text(p: &Path, body: &str) -> bool {
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::write(p, body).is_ok()
}
fn append_text(p: &Path, body: &str) -> bool {
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    match std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(p)
    {
        Ok(mut f) => f.write_all(body.as_bytes()).is_ok(),
        Err(_) => false,
    }
}
/// nora_now：年份 <2024（开机时钟未就绪）写 clock-not-ready(+开机秒)。
fn now_stamp() -> String {
    let e = epoch();
    let (y, ..) = crate::tz::local_parts(e);
    if y < 2024 {
        format!("clock-not-ready(+{}s)", uptime())
    } else {
        crate::tz::format_local(e)
    }
}
/// service svc_log：daemon.log 超 4MB 停笔（守护 fd 轮转管辖，shell
/// 这边不能 mv），格式 "<时间> service: <msg>"。
fn svc_log(ctx: &Ctx, msg: &str) {
    let log = ctx.data.join("log/daemon.log");
    if file_size(&log) >= 4_194_304 {
        return;
    }
    append_text(&log, &format!("{} service: {}\n", now_stamp(), msg));
}
fn append_daemon_log(ctx: &Ctx, line: &str) {
    append_text(&ctx.data.join("log/daemon.log"), &format!("{line}\n"));
}
/// ipblk_log：ipblk.log 超 32KB 留最后 200 行。
fn ipblk_log(ctx: &Ctx, msg: &str) {
    if !ctx.data.is_dir() {
        return;
    }
    let log = ctx.data.join("log/ipblk.log");
    append_text(&log, &format!("{} {}\n", now_stamp(), msg));
    if file_size(&log) > 32768 {
        let text = read_lossy(&log);
        let lines: Vec<&str> = text.lines().collect();
        let tail = &lines[lines.len().saturating_sub(200)..];
        let tmp = ctx
            .data
            .join(format!("log/ipblk.log.tmp.{}", std::process::id()));
        if write_text(&tmp, &format!("{}\n", tail.join("\n"))) {
            let _ = std::fs::rename(&tmp, &log);
        }
        let _ = std::fs::remove_file(&tmp);
    }
}
fn token() -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{:x}", std::process::id(), epoch(), n & 0xffff_ffff)
}

// ================= config（cfg_get/cfg_set 口径） =================

fn trim_cfg(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
}
fn parse_cfg_text(text: &str, map: &mut HashMap<String, String>) {
    for line in text.lines() {
        let Some(eq) = line.find('=') else { continue };
        let k = trim_cfg(&line[..eq]);
        if k.is_empty()
            || !k
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
            || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        map.insert(k.to_string(), trim_cfg(&line[eq + 1..]).to_string());
    }
}
/// cfg_get 语义：用户表优先（显式空值也算有，不退默认），缺键退包内
/// 默认表；重复键末行优先；键值剥空格/tab/CR。
fn cfg_map_from(user: &str, default: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(d) = default {
        parse_cfg_text(d, &mut map);
    }
    parse_cfg_text(user, &mut map);
    map
}

#[derive(Clone, Default)]
struct Cfg {
    map: HashMap<String, String>,
}
impl Cfg {
    fn load(ctx: &Ctx) -> Cfg {
        let user_path = ctx.data.join("config");
        let def_path = ctx.moddir.join("data/config");
        let same = user_path == def_path
            || (user_path.exists()
                && def_path.exists()
                && std::fs::canonicalize(&user_path).ok() == std::fs::canonicalize(&def_path).ok());
        let user = read_lossy(&user_path);
        let def = if same {
            None
        } else {
            Some(read_lossy(&def_path))
        };
        Cfg {
            map: cfg_map_from(&user, def.as_deref()),
        }
    }
    fn get(&self, k: &str) -> String {
        self.map.get(k).cloned().unwrap_or_default()
    }
    fn get_or(&self, k: &str, d: &str) -> String {
        match self.map.get(k) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => d.to_string(),
        }
    }
    fn enabled(&self) -> bool {
        enabled_raw(self.map.get("ENABLED").map(|s| s.as_str()))
    }
    fn ipblk_mode(&self) -> i32 {
        match self.get_or("IPBLK_MODE", "1").as_str() {
            "0" => 0,
            "2" => 2,
            _ => 1,
        }
    }
}
/// r37 ENABLED 精确判定：缺键/空=默认开，显式值只有恰好 "1" 才开。
fn enabled_raw(v: Option<&str>) -> bool {
    match v {
        None => true,
        Some("") => true,
        Some("1") => true,
        Some(_) => false,
    }
}

/// key=value 状态文件解析（末行优先，值剥 CR；svc_kv 取首行处用
/// kv_first）。纯函数供单测。
fn parse_kv_text(text: &str, first: bool) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some(eq) = line.find('=') {
            let k = &line[..eq];
            if first && map.contains_key(k) {
                continue;
            }
            map.insert(
                k.to_string(),
                line[eq + 1..].trim_end_matches('\r').to_string(),
            );
        }
    }
    map
}
fn kv_file(p: &Path) -> HashMap<String, String> {
    parse_kv_text(&read_lossy(p), false)
}
fn kv_first(p: &Path, k: &str) -> String {
    parse_kv_text(&read_lossy(p), true)
        .get(k)
        .cloned()
        .unwrap_or_default()
}
fn parse_i64(s: &str) -> i64 {
    s.trim().parse().unwrap_or(0)
}
fn first_field_i64(text: &str) -> i64 {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}
fn read_stamp_i64(p: &Path) -> i64 {
    first_field_i64(&read_lossy(p))
}

// ---- 目录锁（mkdir 原子 + owner 文件，格式与 shell 逐字兼容） ----

struct OwnedDirLock {
    dir: PathBuf,
    owner_file: PathBuf,
    content: String,
}
impl Drop for OwnedDirLock {
    fn drop(&mut self) {
        // 只删自己持有的锁：owner 内容对不上说明已被接管，不删别人的。
        if read_lossy(&self.owner_file).trim_end() == self.content.trim_end() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}
fn try_mkdir_lock(dir: &Path, owner_name: &str, content: &str) -> Option<OwnedDirLock> {
    if let Some(parent) = dir.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::create_dir(dir).is_err() {
        return None;
    }
    let owner_file = dir.join(owner_name);
    let _ = std::fs::write(&owner_file, content);
    Some(OwnedDirLock {
        dir: dir.to_path_buf(),
        owner_file,
        content: content.to_string(),
    })
}
/// 回收死锁：复读 owner 全文未变才 mv 走再删，防删刚被接管的新锁。
fn recycle_lock_dir(dir: &Path, owner_name: &str, seen_content: &str) {
    if read_lossy(&dir.join(owner_name)) != seen_content {
        return;
    }
    let stale = PathBuf::from(format!("{}.stale.{}", dir.display(), std::process::id()));
    if std::fs::rename(dir, &stale).is_ok() {
        let _ = std::fs::remove_dir_all(&stale);
    }
}

fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    let r = unsafe { crate::sys::kill(pid as i32, 0) };
    r == 0 || crate::sys::errno() == crate::sys::EPERM
}
fn proc_state(pid: i64) -> String {
    let text = read_lossy(&PathBuf::from(format!("/proc/{pid}/stat")));
    match text.rfind(')') {
        Some(i) => text[i + 1..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string(),
        None => String::new(),
    }
}
fn cmdline_joined(pid: i64) -> String {
    crate::util::proc_cmdline(pid as i32)
        .map(|p| p.join(" "))
        .unwrap_or_default()
}

/// cfg_lock：$DATA/config.lock，holder="<pid> <epoch> <token>"，stale
/// 只认 holder 已死，活着就等约 10 秒（cfg 写是毫秒级短临界区）。
fn cfg_lock_acquire(ctx: &Ctx) -> Option<OwnedDirLock> {
    let dir = ctx.data.join("run/config.lock");
    let content = format!("{} {} {}\n", std::process::id(), epoch(), token());
    for i in 0..100 {
        if let Some(l) = try_mkdir_lock(&dir, "holder", &content) {
            return Some(l);
        }
        let holder = read_lossy(&dir.join("holder"));
        let pid = first_field_i64(&holder);
        if pid > 0 && !pid_alive(pid) {
            recycle_lock_dir(&dir, "holder", &holder);
        } else if pid <= 0 && i >= 5 {
            // holder 缺失/非法：给写窗口后按死锁回收（复读比对在内）
            recycle_lock_dir(&dir, "holder", &holder);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

/// cfg_set 批量版：持 cfg_lock 原子写（tmp+sync+mv），目标键只留一行
/// （原位或追加，带空格手改行也清），其余行原样；写后清面板/ipblk
/// 缓存。任一步失败返回 false，绝不假成功。
fn cfg_write(ctx: &Ctx, updates: &[(&str, &str)]) -> bool {
    let _ = std::fs::create_dir_all(&ctx.data);
    let Some(_lock) = cfg_lock_acquire(ctx) else {
        eprintln!("error: config busy (another panel write in progress)");
        return false;
    };
    let path = ctx.data.join("config");
    let body = read_lossy(&path);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = String::new();
    for line in body.lines() {
        let k = trim_cfg(line.split('=').next().unwrap_or(""));
        if let Some((uk, v)) = updates.iter().find(|(uk, _)| *uk == k) {
            if seen.insert(uk) {
                out.push_str(&format!("{uk}={v}\n"));
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    for (k, v) in updates {
        if !seen.contains(k) {
            out.push_str(&format!("{k}={v}\n"));
        }
    }
    let tmp = ctx.data.join(format!("run/config.tmp.{}", std::process::id()));
    let ok = (|| -> bool {
        let mut f = match std::fs::File::create(&tmp) {
            Ok(f) => f,
            Err(_) => return false,
        };
        if f.write_all(out.as_bytes()).is_err() {
            return false;
        }
        let _ = f.sync_all();
        drop(f);
        std::fs::rename(&tmp, &path).is_ok()
    })();
    let _ = std::fs::remove_file(&tmp);
    if !ok {
        return false;
    }
    for name in [
        ".panel_core.cache",
        ".panel_tools.cache",
        ".ipblk_status.cache",
        ".ipblk_status.cache.ts",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, name));
    }
    true
}

/// cfg_merge 等价：config 缺失从默认表拷，缺键补齐/规范化走 panel
/// 既有 ensure_config_keys（只 append 缺键、不覆盖用户值）。
fn cfg_merge(ctx: &Ctx) {
    let cfg = ctx.data.join("config");
    if !cfg.exists() {
        let def = ctx.moddir.join("data/config");
        if def.exists() && def != cfg {
            let _ = std::fs::create_dir_all(&ctx.data);
            let _ = std::fs::copy(&def, &cfg);
        }
    }
    crate::panel::ensure_config_keys(&cfg);
}

// ================= spawn / 有界运行 / fork 任务 =================

fn self_exe(ctx: &Ctx) -> PathBuf {
    crate::util::self_exe_path(&ctx.bin)
}

/// detached spawn：经本二进制 --detach（setsid + 关全部非 CLOEXEC
/// 继承 fd + 0/1/2=/dev/null 或 --log append）exec 目标，pid 不变、
/// 进程组=pid，超时可按组杀。--detach 不可用时退 setsid/nohup/直起
/// （shell nora_detach 同口径）。只保证 spawn 成功，不保证目标成功。
fn spawn_detached(
    ctx: &Ctx,
    argv: &[String],
    log: Option<&Path>,
    extra_env: &[(String, String)],
) -> Option<i32> {
    if argv.is_empty() {
        return None;
    }
    // argv[0] 带 (deleted) 或不存在：剥后缀重试，仍不存在直接失败，
    // 不让 setsid 假成功害上层干等 20s
    let argv_owned: Vec<String>;
    let argv: &[String] = if argv[0].contains('/') {
        let clean = argv[0].strip_suffix(" (deleted)").unwrap_or(&argv[0]);
        if !Path::new(clean).exists() {
            append_daemon_log(ctx, &format!("{} spawn: 目标不存在 {}", now_stamp(), argv[0]));
            return None;
        }
        if clean != argv[0] {
            argv_owned = std::iter::once(clean.to_string()).chain(argv[1..].iter().cloned()).collect();
            &argv_owned
        } else { argv }
    } else { argv };
    let exe = self_exe(ctx);
    if exe.exists() {
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--detach");
        if let Some(l) = log {
            cmd.arg("--log").arg(l);
        }
        cmd.arg("--");
        for a in argv {
            cmd.arg(a);
        }
        for (k, v) in ctx.child_envs(extra_env) {
            cmd.env(k, v);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Ok(child) = cmd.spawn() {
            return Some(child.id() as i32);
        }
    }
    // 兜底：setsid / nohup / 直起，输出落 log 或 /dev/null
    let (prog, rest): (String, &[String]) = if let Some(s) = crate::util::look_path("setsid") {
        (s.to_string_lossy().into_owned(), argv)
    } else if let Some(s) = crate::util::look_path("nohup") {
        (s.to_string_lossy().into_owned(), argv)
    } else {
        (argv[0].clone(), &argv[1..])
    };
    let mut cmd = std::process::Command::new(&prog);
    if prog.ends_with("setsid") || prog.ends_with("nohup") {
        for a in argv {
            cmd.arg(a);
        }
    } else {
        for a in rest {
            cmd.arg(a);
        }
    }
    for (k, v) in ctx.child_envs(extra_env) {
        cmd.env(k, v);
    }
    cmd.stdin(std::process::Stdio::null());
    match log {
        Some(l) => {
            if let Some(d) = l.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            match std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(l)
            {
                Ok(f) => {
                    let f2 = f.try_clone().ok();
                    cmd.stdout(f);
                    if let Some(f2) = f2 {
                        cmd.stderr(f2);
                    }
                }
                Err(_) => {
                    cmd.stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                }
            }
        }
        None => {
            cmd.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    cmd.spawn().ok().map(|c| c.id() as i32)
}

enum ChildState {
    Running,
    Exited(i32),
    Gone,
}
fn poll_child(pid: i32) -> ChildState {
    let mut status: i32 = 0;
    let r = unsafe { crate::sys::waitpid(pid, &mut status, crate::sys::WNOHANG) };
    if r == pid {
        if status & 0x7f == 0 {
            ChildState::Exited((status >> 8) & 0xff)
        } else {
            ChildState::Exited(128 + (status & 0x7f))
        }
    } else if r == 0 {
        ChildState::Running
    } else {
        ChildState::Gone
    }
}
fn kill_group(pid: i32, sig: i32) {
    // detached/fork 任务 setsid 后 pgid=pid；组杀失败退单杀。
    if unsafe { crate::sys::kill(-pid, sig) } != 0 {
        unsafe { crate::sys::kill(pid, sig) };
    }
}
static CAPTURE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 有界同步运行：detached 独立 session，超时 TERM 进程组、1 秒后
/// KILL，返回 (rc, 捕获输出, 是否超时)。capture 时输出落 DATA 唯一
/// 临时文件再读回（防管道塞满死锁）；log_append 时输出 append 到
/// 指定日志不捕获。spawn 失败 rc=127。
fn run_bounded(
    ctx: &Ctx,
    argv: &[String],
    timeout_s: i64,
    capture: bool,
    log_append: Option<&Path>,
    extra_env: &[(String, String)],
) -> (i32, String, bool) {
    // r180: 清链/残留扫描的 iptables 也走跨进程 gate
    let _slot = if !argv.is_empty() && crate::ipt::is_ipt_bin(&argv[0]) {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_secs(10)) {
            Some(g) => Some(g),
            None => return (4, "xtables lock: iptables gate busy".into(), false),
        }
    } else { None };
    let cap_path = if capture {
        let seq = CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
        Some(ctx.data.join(format!(
            ".wd_capture.{}.{}.{}",
            std::process::id(),
            crate::sys::mono_ms(),
            seq
        )))
    } else {
        None
    };
    let log_ref = cap_path.as_deref().or(log_append);
    let Some(pid) = spawn_detached(ctx, argv, log_ref, extra_env) else {
        return (127, String::new(), false);
    };
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(timeout_s.max(1) as u64);
    let mut timed_out = false;
    let rc = loop {
        match poll_child(pid) {
            ChildState::Exited(rc) => break rc,
            ChildState::Gone => break 1,
            ChildState::Running => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    kill_group(pid, crate::sys::SIGTERM);
                    let kd = std::time::Instant::now() + std::time::Duration::from_secs(1);
                    let mut done = None;
                    while std::time::Instant::now() < kd {
                        match poll_child(pid) {
                            ChildState::Exited(_) | ChildState::Gone => {
                                done = Some(124);
                                break;
                            }
                            ChildState::Running => {
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                        }
                    }
                    if done.is_none() {
                        kill_group(pid, crate::sys::SIGKILL);
                        let mut status: i32 = 0;
                        unsafe { crate::sys::waitpid(pid, &mut status, 0) };
                    }
                    break 124;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    };
    let out = cap_path.as_ref().map(|p| read_lossy(p)).unwrap_or_default();
    if let Some(p) = cap_path {
        let _ = std::fs::remove_file(p);
    }
    (rc, out, timed_out)
}

fn adblock_argv(ctx: &Ctx, args: &[&str]) -> Vec<String> {
    let mut v = vec![ctx.adblock_sh().to_string_lossy().into_owned()];
    v.extend(args.iter().map(|s| s.to_string()));
    v
}
fn spawn_adblock(ctx: &Ctx, args: &[&str], log: Option<&Path>) -> Option<i32> {
    spawn_detached(ctx, &adblock_argv(ctx, args), log, &[])
}
/// ipblk 本体子命令 argv（self-exec，不再经 adblock.sh/ipblk.sh）
fn self_argv(ctx: &Ctx, args: &[&str]) -> Vec<String> {
    let exe = crate::util::self_exe_path(&ctx.bin);
    let mut v = vec![exe.to_string_lossy().into_owned()];
    v.extend(args.iter().map(|s| s.to_string()));
    v
}
fn spawn_self(ctx: &Ctx, args: &[&str], log: Option<&Path>) -> Option<i32> {
    spawn_detached(ctx, &self_argv(ctx, args), log, &[])
}
fn run_adblock(ctx: &Ctx, args: &[&str], timeout_s: i64) -> (i32, String, bool) {
    run_bounded(ctx, &adblock_argv(ctx, args), timeout_s, true, None, &[])
}

/// iprev-* 回调：ipblk 本体已在二进制内，self-exec 有界同步跑，
/// 失败记 daemon.log 并返回 false（不假成功）。
fn iprev_callback(ctx: &Ctx, args: &[&str], timeout_s: i64) -> bool {
    let (rc, out, timed_out) = run_bounded(ctx, &self_argv(ctx, args), timeout_s, true, None, &[]);
    if rc != 0 {
        let first = out.lines().next().unwrap_or("").trim().to_string();
        append_daemon_log(
            ctx,
            &format!(
                "{} watchdog: {} rc={}{} {}",
                now_stamp(),
                args.join(" "),
                rc,
                if timed_out { " (timeout, killed)" } else { "" },
                first
            ),
        );
        return false;
    }
    true
}
/// mode-converge 回调：档位收敛本体在 ipblk.rs，self-exec 有界同步跑。
fn mode_converge(ctx: &Ctx, mode: i32) -> bool {
    let m = mode.to_string();
    let (rc, _out, timed_out) =
        run_bounded(ctx, &self_argv(ctx, &["mode-converge", &m]), 90, true, None, &[]);
    if rc != 0 {
        append_daemon_log(
            ctx,
            &format!(
                "{} watchdog: mode-converge {mode} rc={rc}{}",
                now_stamp(),
                if timed_out { " (timeout, killed)" } else { "" }
            ),
        );
        return false;
    }
    true
}
/// nora_ipblk_reapply_bg：ENABLED 门内 detached iprev-ensure 从现有
/// 清单重灌，rc 落 daemon.log。返回子进程 pid 供看护回收。
fn iprev_reapply_bg(ctx: &Ctx) -> Option<i32> {
    if !Cfg::load(ctx).enabled() {
        return None;
    }
    let script = "\"$1\" iprev-ensure; echo \"$(date '+%Y-%m-%d %H:%M:%S') ensure-all: iprev-ensure rc=$?\" >> \"$2\"";
    spawn_detached(
        ctx,
        &[
            "sh".into(),
            "-c".into(),
            script.into(),
            "_".into(),
            self_argv(ctx, &[])[0].clone(),
            ctx.data.join("log/daemon.log").to_string_lossy().into_owned(),
        ],
        None,
        &[],
    )
}

#[derive(Clone, Copy, PartialEq)]
enum ForkTask {
    Ensure,
    StopDaemon,
    MinuteTick,
    ListsEnsure,
    ShieldLater,
    PrivateDnsTick,
    WifiCaptiveTick,
}
fn run_fork_task(ctx: &Ctx, task: ForkTask) -> i32 {
    match task {
        ForkTask::Ensure => ensure_internal(ctx),
        ForkTask::StopDaemon => match stop_daemon(ctx) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        ForkTask::MinuteTick => {
            minute_tick_internal(ctx);
            println!("ok");
            0
        }
        ForkTask::ListsEnsure => lists_ensure(ctx),
        ForkTask::ShieldLater => shield_later_internal(ctx),
        ForkTask::PrivateDnsTick => {
            if let Some(snap) = settings_snapshot(ctx) {
                private_dns_apply(ctx, &snap);
            }
            0
        }
        ForkTask::WifiCaptiveTick => {
            if let Some(snap) = settings_snapshot(ctx) {
                wifi_captive_apply(ctx, &snap);
            }
            0
        }
    }
}

/// fork+setsid+关 fd 跑内部任务（看护 ensure/stop/minute 等异步单飞
/// 用，不依赖子命令名接线、不解析 shell）。子进程 stdout/stderr 落
/// log（append）或 /dev/null，stdin /dev/null；信号恢复默认以便按组
/// 杀。fork 失败返回 None，调用方如实记失败/退避。
fn fork_task(ctx: &Ctx, task: ForkTask, log: Option<&Path>) -> Option<i32> {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let pid = unsafe { crate::sys::fork() };
    if pid < 0 {
        return None;
    }
    if pid > 0 {
        return Some(pid);
    }
    // ---- 子进程：只做 setsid/重定向/关 fd 后跑任务，最后 _exit ----
    unsafe {
        crate::sys::setsid();
        crate::sys::signal(crate::sys::SIGTERM, 0);
        crate::sys::signal(crate::sys::SIGINT, 0);
    }
    let open = |p: &str, flags: i32| -> i32 {
        match std::ffi::CString::new(p) {
            Ok(c) => unsafe { crate::sys::open(c.as_ptr() as *const u8, flags, 0o644i32) },
            Err(_) => -1,
        }
    };
    let devnull = open("/dev/null", crate::sys::O_RDWR);
    if devnull >= 0 {
        unsafe { crate::sys::dup2(devnull, 0) };
    }
    let out_fd = match log {
        Some(l) => {
            if let Some(d) = l.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            let f = open(
                &l.to_string_lossy(),
                crate::sys::O_CREAT | crate::sys::O_WRONLY | crate::sys::O_APPEND,
            );
            if f >= 0 {
                f
            } else {
                devnull
            }
        }
        None => devnull,
    };
    if out_fd >= 0 {
        unsafe {
            crate::sys::dup2(out_fd, 1);
            crate::sys::dup2(out_fd, 2);
        }
    }
    for fd in crate::sys::list_fds() {
        if fd <= 2 {
            continue;
        }
        let close_it = match crate::sys::fdinfo_flags(fd) {
            Some(flags) => crate::detach::detach_should_close(flags, true, ""),
            None => crate::detach::detach_should_close(0, false, &crate::sys::fd_link(fd)),
        };
        if close_it {
            unsafe { crate::sys::close(fd) };
        }
    }
    for (k, v) in ctx.child_envs(&[]) {
        std::env::set_var(k, v);
    }
    let rc = run_fork_task(ctx, task);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    unsafe { crate::sys::_exit(rc) }
}

// ================= 守护进程识别 =================

/// daemon.pid 解析："<pid> <starttime> <version>"，旧格式只有 pid。
fn parse_pidfile(text: &str) -> (i64, String, String) {
    let first = text.lines().next().unwrap_or("");
    let mut f = first.split_whitespace();
    let pid_s = f.next().unwrap_or("");
    let start = f.next().unwrap_or("").to_string();
    let ver = f.next().unwrap_or("").trim_end_matches('\r').to_string();
    let pid: i64 = if !pid_s.is_empty() && pid_s.chars().all(|c| c.is_ascii_digit()) {
        pid_s.parse().unwrap_or(0)
    } else {
        0
    };
    (pid, start, ver)
}
fn pidfile(ctx: &Ctx) -> (i64, String, String) {
    parse_pidfile(&read_lossy(&ctx.pidfile()))
}
/// argv 判定：fetch/probe/parse-rules 与守护同 exe，只认 --start/无参
/// （r85）；cmdline 空（读不到）放行给 exe 判定（shell 同口径）。
fn daemon_argv_ok(parts: &[String]) -> bool {
    if parts.is_empty() {
        return true;
    }
    let base = crate::util::basename(parts[0].trim());
    if base != "nora-adblockd" && base != "nora-adblockd-arm64" {
        return false;
    }
    match parts.get(1) {
        None => true,
        Some(a) => a == "--start",
    }
}
fn exe_clean(pid: i64) -> String {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string()
}
fn exe_owned(ctx: &Ctx, exe: &str) -> bool {
    if exe.is_empty() {
        return false;
    }
    let bin = ctx.bin.to_string_lossy().into_owned();
    let bin_real = std::fs::canonicalize(&ctx.bin)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let arm = ctx
        .moddir
        .join("bin/nora-adblockd-arm64")
        .to_string_lossy()
        .into_owned();
    let self_exe = crate::util::self_exe_string(&ctx.bin);
    exe == bin
        || (!bin_real.is_empty() && exe == bin_real)
        || exe == arm
        || (!self_exe.is_empty() && exe == self_exe)
        || exe.ends_with("/modules/nora_adblock/nora-adblockd")
        || exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
        || exe.ends_with("/nora_adblock_temproot/nora-adblockd")
}
/// daemon_pid_owned：exe 必须是本模块二进制（去 deleted 后缀）且
/// argv 是守护形态。exe 读不到判不属于我们，宁可不杀不赌 pid。
fn daemon_pid_owned(ctx: &Ctx, pid: i64) -> bool {
    if pid <= 0 || !Path::new(&format!("/proc/{pid}")).exists() {
        return false;
    }
    let parts = crate::util::proc_cmdline(pid as i32).unwrap_or_default();
    if !daemon_argv_ok(&parts) {
        return false;
    }
    exe_owned(ctx, &exe_clean(pid))
}
/// daemon_pids：pidfile（归属校验过）+ /proc 全扫 exe 匹配，去重。
fn daemon_pids(ctx: &Ctx) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    let (pf_pid, _, _) = pidfile(ctx);
    if pf_pid > 0 && daemon_pid_owned(ctx, pf_pid) {
        out.push(pf_pid);
    }
    if let Ok(rd) = std::fs::read_dir("/proc") {
        let mut scanned: Vec<i64> = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let pid: i64 = name.parse().unwrap_or(0);
            if pid <= 0 || out.contains(&pid) {
                continue;
            }
            // exe 先行：不匹配直接否，匹配才读 cmdline 排除子命令进程
            if exe_owned(ctx, &exe_clean(pid)) && daemon_pid_owned(ctx, pid) {
                scanned.push(pid);
            }
        }
        scanned.sort_unstable();
        out.extend(scanned);
    }
    out
}
fn current_pid(ctx: &Ctx) -> i64 {
    let (pid, _, _) = pidfile(ctx);
    if pid > 0 && daemon_pid_owned(ctx, pid) {
        pid
    } else {
        0
    }
}
fn pidfile_repair(ctx: &Ctx, pid: i64) -> bool {
    if pid <= 0 || !daemon_pid_owned(ctx, pid) {
        return false;
    }
    let start = crate::util::proc_starttime(pid as i32).unwrap_or(0);
    let bv = binary_version(ctx);
    let body = if start > 0 && !bv.is_empty() {
        format!("{pid} {start} {bv}\n")
    } else {
        format!("{pid}\n")
    };
    write_text(&ctx.pidfile(), &body)
}
fn ensure_bin_exec(ctx: &Ctx) -> bool {
    // r124: bin/ 副本自愈落位根目录,执行位丢失先补
    let top = ctx.moddir.join("nora-adblockd");
    if !top.is_file() {
        let alt = ctx.moddir.join("bin/nora-adblockd-arm64");
        if alt.is_file() {
            let _ = std::fs::set_permissions(&alt, std::fs::Permissions::from_mode(0o755));
            if std::fs::copy(&alt, &top).is_ok() {
                let _ = std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    if !ctx.bin.is_file() {
        return false;
    }
    let is_exec = std::fs::metadata(&ctx.bin)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false);
    if !is_exec {
        let _ = std::fs::set_permissions(&ctx.bin, std::fs::Permissions::from_mode(0o755));
    }
    std::fs::metadata(&ctx.bin)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
fn bin_has(ctx: &Ctx, needle: &str) -> bool {
    match std::fs::read(&ctx.bin) {
        Ok(bytes) => bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
        Err(_) => false,
    }
}
fn valid_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 3
        && parts[..3].iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
        })
}
/// binary_version：.binver 缓存（二进制更新则作废），先 grep
/// parse-rules 确认认得 --version（旧二进制裸调会误启守护），输出
/// x.y.z 形才认并回写缓存。
fn binary_version(ctx: &Ctx) -> String {
    let cache = ctx.data.join("run/.binver");
    if ctx.bin.is_file() && cache.is_file() && mtime_epoch(&ctx.bin) <= mtime_epoch(&cache) {
        let v = read_lossy(&cache)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        if valid_version(&v) {
            return v;
        }
    }
    if !ensure_bin_exec(ctx) || !bin_has(ctx, "parse-rules") {
        return String::new();
    }
    let argv = vec![
        ctx.bin.to_string_lossy().into_owned(),
        "--version".to_string(),
    ];
    let (rc, out, _) = run_bounded(ctx, &argv, 5, true, None, &[]);
    if rc != 0 {
        return String::new();
    }
    let v = out
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('\r')
        .to_string();
    if valid_version(&v) {
        let _ = write_text(&cache, &format!("{v}\n"));
        v
    } else {
        String::new()
    }
}
fn module_prop(ctx: &Ctx) -> (String, String) {
    let kv = kv_file(&ctx.moddir.join("module.prop"));
    (
        kv.get("version")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string(),
        kv.get("versionCode")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string(),
    )
}
fn daemon_pid_age_s(pid: i64) -> Option<i64> {
    let start = crate::util::proc_starttime(pid as i32)?;
    // starttime 时钟滴答，CLK_TCK 按 100（shell 同口径）
    let age = uptime() - (start / 100) as i64;
    Some(age.max(0))
}
/// daemon_pid_is_current 纯判定：exe 已删/路径不对=stale；pidfile 与
/// 二进制版本都已知时比版本；pidfile 版本还没写（启动中）年龄
/// <120s 认 current，防并发 ensure 把刚起的守护判 stale 杀掉。
fn is_current_decision(
    exe_raw: &str,
    exe_is_bin: bool,
    pidfile_ver: &str,
    binary_ver: &str,
    age_s: Option<i64>,
) -> bool {
    if exe_raw.ends_with("(deleted)") || !exe_is_bin {
        return false;
    }
    if !pidfile_ver.is_empty() && !binary_ver.is_empty() {
        return pidfile_ver == binary_ver;
    }
    if pidfile_ver.is_empty() {
        return match age_s {
            None => true,
            Some(a) => a < 120,
        };
    }
    false
}
fn daemon_pid_is_current(ctx: &Ctx, pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    let exe_raw = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let bin = ctx.bin.to_string_lossy().into_owned();
    let bin_real = std::fs::canonicalize(&ctx.bin)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe_is_bin = exe_raw == bin || (!bin_real.is_empty() && exe_raw == bin_real);
    let (_, _, pv) = pidfile(ctx);
    let bv = binary_version(ctx);
    is_current_decision(&exe_raw, exe_is_bin, &pv, &bv, daemon_pid_age_s(pid))
}
fn current_daemon_ok(ctx: &Ctx) -> bool {
    let pid = current_pid(ctx);
    pid > 0 && daemon_pid_is_current(ctx, pid)
}
fn daemon_fast_ok(ctx: &Ctx) -> bool {
    if !current_daemon_ok(ctx) {
        return false;
    }
    let (_, _, pv) = pidfile(ctx);
    let bv = binary_version(ctx);
    pv.is_empty() || bv.is_empty() || pv == bv
}
/// service nora_daemon_alive：pidfile pid 存活 + cmdline/comm 含
/// nora-adblockd（廉价判活，5 秒一轮）。
fn daemon_alive_light(ctx: &Ctx) -> bool {
    let (pid, _, _) = pidfile(ctx);
    if pid <= 0 || !pid_alive(pid) {
        return false;
    }
    if cmdline_joined(pid).contains("nora-adblockd") {
        return true;
    }
    let stat = read_lossy(&PathBuf::from(format!("/proc/{pid}/stat")));
    stat.contains("(nora-adblockd)")
}
/// is_running：pidfile 路径廉价先查，失效时 3 秒负缓存
/// .daemon_down.stamp（uptime）挡全扫，命中修复 pidfile。
fn is_running(ctx: &Ctx) -> (bool, i64) {
    let pid = current_pid(ctx);
    if pid > 0 {
        return (true, pid);
    }
    let stamp = ctx.data.join("run/.daemon_down.stamp");
    let up = uptime();
    let at = read_stamp_i64(&stamp);
    if at > 0 && (0..3).contains(&(up - at)) {
        return (false, 0);
    }
    let live = daemon_pids(ctx);
    if live.is_empty() {
        let _ = write_text(&stamp, &format!("{up}\n"));
        return (false, 0);
    }
    let _ = std::fs::remove_file(&stamp);
    let first = live[0];
    pidfile_repair(ctx, first);
    (true, first)
}
fn wait_stopped(ctx: &Ctx, polls: i32) -> bool {
    // 每 0.2 秒 pidfile 廉价查，全扫约 1 秒一次（r69）
    for i in 0..polls {
        if current_pid(ctx) == 0 && i % 5 == 0 && daemon_pids(ctx).is_empty() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    daemon_pids(ctx).is_empty()
}
fn wait_pids_gone(pids: &[i64], polls: i32) -> bool {
    for _ in 0..polls {
        let alive = pids.iter().any(|p| {
            Path::new(&format!("/proc/{p}")).exists()
                && !matches!(proc_state(*p).as_str(), "Z" | "")
        });
        if !alive {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    false
}
fn panel_port(ctx: &Ctx) -> i64 {
    let p = parse_i64(&Cfg::load(ctx).get_or("PANEL_PORT", "8891"));
    if p > 0 {
        p
    } else {
        8891
    }
}
/// 面板端口是否在监听：解析 /proc/net/tcp{,6} LISTEN(0A) 本地端口
/// （shell ss/netstat/grep 同目的，grep 版会误报远端端口，这里更准）。
fn port_listening(ctx: &Ctx) -> bool {
    let want = format!("{:04X}", panel_port(ctx));
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for line in read_lossy(Path::new(f)).lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                if let Some((_, port)) = fields[1].rsplit_once(':') {
                    if port == want && fields[3] == "0A" {
                        return true;
                    }
                }
            }
        }
    }
    false
}
fn panel_port_owner(ctx: &Ctx) -> String {
    // 经 /proc/net/tcp inode 反查 /proc/*/fd 的 socket 链接
    let want = format!("{:04X}", panel_port(ctx));
    let mut inodes: HashSet<String> = HashSet::new();
    for f in ["/proc/net/tcp", "/proc/net/tcp6"] {
        for line in read_lossy(Path::new(f)).lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 10 {
                if let Some((_, port)) = fields[1].rsplit_once(':') {
                    if port == want && fields[3] == "0A" {
                        inodes.insert(fields[9].to_string());
                    }
                }
            }
        }
    }
    if inodes.is_empty() {
        return String::new();
    }
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(fds) = std::fs::read_dir(format!("/proc/{name}/fd")) {
                for fd in fds.flatten() {
                    if let Ok(target) = std::fs::read_link(fd.path()) {
                        let t = target.to_string_lossy().into_owned();
                        if let Some(ino) =
                            t.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']'))
                        {
                            if inodes.contains(ino) {
                                let comm = read_lossy(&PathBuf::from(format!("/proc/{name}/comm")));
                                return format!("{}/{}", name, comm.trim());
                            }
                        }
                    }
                }
            }
        }
    }
    String::new()
}
fn bin_status_running(ctx: &Ctx) -> bool {
    if !ctx.bin.is_file() {
        return false;
    }
    let argv = vec![
        ctx.bin.to_string_lossy().into_owned(),
        "--status".to_string(),
    ];
    let (rc, out, _) = run_bounded(ctx, &argv, 5, true, None, &[]);
    rc == 0 && out.lines().any(|l| l.starts_with("running"))
}

// ================= 维护标志 / 日志门 / 名单与云状态回收 =================

fn alt_moddir(moddir: &Path) -> PathBuf {
    let s = moddir.to_string_lossy().into_owned();
    if s.contains("/modules_update/") {
        PathBuf::from(s.replacen("/modules_update/", "/modules/", 1))
    } else if s.contains("/modules/") {
        PathBuf::from(s.replacen("/modules/", "/modules_update/", 1))
    } else {
        moddir.to_path_buf()
    }
}
/// 维护标志双写（modules/modules_update/temproot 三轨看护都看得到），
/// 副轨只在它本身是完整模块（有 module.prop）时写，绝不在
/// modules_update 下建毒目录（KernelSU 会拿空 data 换掉正式模块）。
fn maintain_set(ctx: &Ctx) {
    let body = format!("{} {}\n", epoch(), std::process::id());
    let _ = std::fs::create_dir_all(&ctx.data);
    let tmp = ctx
        .data
        .join(format!("run/.maintain-stop.tmp.{}", std::process::id()));
    if write_text(&tmp, &body) {
        let _ = std::fs::rename(&tmp, ctx.data.join("run/.maintain-stop"));
    }
    let _ = std::fs::remove_file(&tmp);
    let temproot = Path::new("/data/adb/nora_adblock_temproot");
    if temproot.join("module.prop").is_file() && ctx.data != temproot.join("data") {
        let _ = std::fs::create_dir_all(temproot.join("data"));
        let _ = write_text(&temproot.join("data/run/.maintain-stop"), &body);
    }
    let alt = alt_moddir(&ctx.moddir);
    if alt != ctx.moddir && alt.join("module.prop").is_file() {
        let _ = std::fs::create_dir_all(alt.join("data"));
        let tmp = alt.join(format!("data/run/.maintain-stop.tmp.{}", std::process::id()));
        if write_text(&tmp, &body) {
            let _ = std::fs::rename(&tmp, alt.join("data/run/.maintain-stop"));
        }
        let _ = std::fs::remove_file(&tmp);
    }
}
fn maintain_clear(ctx: &Ctx) {
    let _ = std::fs::remove_file(ctx.data.join("run/.maintain-stop"));
    let alt = alt_moddir(&ctx.moddir);
    let _ = std::fs::remove_file(alt.join("data/run/.maintain-stop"));
    let _ = std::fs::remove_file("/data/adb/nora_adblock_temproot/data/run/.maintain-stop");
    // 清旧双写毒目录（modules_update 下无 module.prop 的残留）
    if alt.to_string_lossy().contains("/modules_update/")
        && alt.is_dir()
        && !alt.join("module.prop").exists()
    {
        let _ = std::fs::remove_dir_all(&alt);
    }
}
fn maintain_active_at(at: i64, now: i64) -> bool {
    at > 0 && (0..180).contains(&(now - at))
}
fn maintain_active(ctx: &Ctx) -> bool {
    maintain_active_at(read_stamp_i64(&ctx.data.join("run/.maintain-stop")), epoch())
}

/// 日志大小门：daemon.log copytruncate（守护 fd 持有不能 mv），其余
/// 轮转 .2→.3→.1。阈值与 shell nora_logs_gate/svc_logs_gate 一致。
fn log_gate_one(path: &Path, limit: u64, copytruncate: bool) {
    if !path.is_file() || file_size(path) < limit {
        return;
    }
    let with_suffix = |s: &str| PathBuf::from(format!("{}{}", path.display(), s));
    if copytruncate {
        if std::fs::copy(path, with_suffix(".1")).is_ok() {
            let _ = std::fs::write(path, b"");
        }
    } else {
        if with_suffix(".2").exists() {
            let _ = std::fs::rename(with_suffix(".2"), with_suffix(".3"));
        }
        if with_suffix(".1").exists() {
            let _ = std::fs::rename(with_suffix(".1"), with_suffix(".2"));
        }
        let _ = std::fs::rename(path, with_suffix(".1"));
    }
}
fn logs_gate(ctx: &Ctx) {
    log_gate_one(&ctx.data.join("log/daemon.log"), 4_194_304, true);
    log_gate_one(&ctx.data.join("log/daemon.stderr"), 524_288, false);
    log_gate_one(&ctx.data.join("log/migrate.log"), 262_144, false);
    log_gate_one(&ctx.data.join("log/config.merge.log"), 262_144, false);
}

/// cloud running 卡死回收（r87）：running_pid 已死/被复用、或 running
/// 超 900s 时回收为 fail（保留 last_success 与计数）；活进程未超时
/// 不动。进度文件未 done 一并置 fail。
fn cloud_recover_decision(
    status: &str,
    pid: i64,
    pid_alive_now: bool,
    cmd_is_adblock: bool,
    age_s: i64,
) -> bool {
    if status != "running" {
        return false;
    }
    if pid > 0 && pid_alive_now && cmd_is_adblock && age_s < 900 {
        return false;
    }
    true
}
fn cloud_recover_stale(ctx: &Ctx) {
    let file = ctx.data.join("run/cloud_status.txt");
    if !file.is_file() {
        return;
    }
    let text = read_lossy(&file);
    let kv = parse_kv_text(&text, true);
    let status = kv.get("status").cloned().unwrap_or_default();
    let pid = parse_i64(kv.get("running_pid").map(|s| s.as_str()).unwrap_or(""));
    let ts = parse_i64(kv.get("running_ts").map(|s| s.as_str()).unwrap_or(""));
    let since = kv.get("running_since").cloned().unwrap_or_default();
    let now = epoch();
    let age = if ts > 0 && now > 0 { now - ts } else { 0 };
    let alive = pid > 0 && pid_alive(pid);
    let cmd_ok = alive && cmdline_joined(pid).contains("adblock");
    if !cloud_recover_decision(&status, pid, alive, cmd_ok, age) {
        return;
    }
    let err = format!(
        "上次更新中断（进程已退出，开始于 {}），旧名单保留，重新更新即可",
        if since.is_empty() {
            "未知".to_string()
        } else {
            since
        }
    );
    let mut out = String::new();
    for line in text.lines() {
        let k = line.split('=').next().unwrap_or("");
        if matches!(
            k,
            "result"
                | "status"
                | "running_since"
                | "running_pid"
                | "running_ts"
                | "error"
                | "error_kind"
                | "error_hint"
        ) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "result=fail\nstatus=fail\nerror={err}\nerror_kind=interrupted\nerror_hint=重新点立即更新；反复中断看诊断包 SUMMARY 的云端/出口项\n"
    ));
    let tmp = ctx.data.join(format!(
        "cloud_status.txt.tmp.recover.{}",
        std::process::id()
    ));
    if write_text(&tmp, &out) && std::fs::rename(&tmp, &file).is_err() {
        let _ = write_text(&file, &out);
    }
    let _ = std::fs::remove_file(&tmp);
    let progress = ctx.data.join("run/cloud_progress.txt");
    if kv_first(&progress, "phase") != "done" {
        let _ = write_text(
            &progress,
            &format!("phase=fail\npct=0\ngot=0\ntotal=0\nerror={err}\n"),
        );
    }
    append_daemon_log(
        ctx,
        &format!(
            "{} cloud update: recovered stale running (pid={pid} age={age}s) -> fail",
            now_stamp()
        ),
    );
}

/// lists-ensure：四份云名单缺失/过短（counts.env 缓存条数或文件大小
/// 门）时 60s 节流触发一次 update-rules-bg；clear-cloud 后不自愈。
fn lists_file_ok(count: Option<i64>, min_count: i64, size: u64, min_bytes: u64) -> bool {
    match count {
        Some(c) => c >= min_count,
        None => size >= min_bytes,
    }
}
fn lists_ensure(ctx: &Ctx) -> i32 {
    if ctx.data.join("run/.cloud_cleared").exists() {
        return 0;
    }
    let counts_path = ctx.data.join("run/counts.env");
    let counts = kv_file(&counts_path);
    let specs: [(&str, &str, i64, u64); 4] = [
        ("blocklist.txt", "block", 1000, 20000),
        ("whitelist.txt", "allow", 20, 1000),
        ("block_wildcard.txt", "wild_block", 5, 300),
        ("allow_wildcard.txt", "wild_allow", 5, 300),
    ];
    let mut need_cloud = false;
    for (file, key, min_count, min_bytes) in specs {
        let path = ctx.listdir.join(file);
        if !path.is_file() {
            need_cloud = true;
            continue;
        }
        // counts.env 不比名单旧时读缓存条数，否则大小门
        let count = if counts_path.is_file() && mtime_epoch(&path) <= mtime_epoch(&counts_path) {
            counts.get(key).and_then(|v| v.trim().parse::<i64>().ok())
        } else {
            None
        };
        if !lists_file_ok(count, min_count, file_size(&path), min_bytes) {
            need_cloud = true;
        }
    }
    if !need_cloud {
        return 0;
    }
    let stamp = ctx.data.join("run/.lists_ensure");
    let last = read_stamp_i64(&stamp);
    let now = epoch();
    if now - last < 60 {
        return 1;
    }
    let _ = write_text(&stamp, &format!("{now}\n"));
    append_daemon_log(
        ctx,
        &format!(
            "{} lists-ensure: 云名单缺失/过短，自动补一次云端更新",
            now_stamp()
        ),
    );
    // 本二进制 update-rules-bg 子命令（单飞锁+后台编排既有路径）
    let exe = self_exe(ctx).to_string_lossy().into_owned();
    match spawn_detached(ctx, &[exe, "update-rules-bg".to_string()], None, &[]) {
        Some(_) => 0,
        None => {
            append_daemon_log(
                ctx,
                &format!("{} lists-ensure: update-rules-bg spawn failed", now_stamp()),
            );
            1
        }
    }
}

// ================= ensure/start 锁 =================

/// ensure 单实例锁（r73）：owner="<pid> <uptime>"，别人正在 ensure
/// 直接 busy 不排队；owner 已死/超龄/僵尸/pid 复用才回收，回收等待
/// 每轮都睡绝不紧循环（vivo 越狱 CPU 吃满教训）。
fn ensure_lock_acquire(ctx: &Ctx) -> Option<OwnedDirLock> {
    let dir = ctx.data.join("run/.ensure.lock");
    let content = format!("{} {}\n", std::process::id(), uptime());
    let mut tries = 0;
    loop {
        if let Some(l) = try_mkdir_lock(&dir, "owner", &content) {
            return Some(l);
        }
        tries += 1;
        if tries > 6 {
            return None;
        }
        let owner = read_lossy(&dir.join("owner"));
        let mut f = owner.split_whitespace();
        let pid: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let at: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let age = uptime() - at;
        if pid > 0 && pid != std::process::id() as i64 && pid_alive(pid) && (0..120).contains(&age)
        {
            let state = proc_state(pid);
            if state != "Z" && !state.is_empty() {
                let cmd = cmdline_joined(pid);
                if cmd.contains("adblock.sh")
                    || (cmd.contains("nora-adblockd")
                        && (cmd.contains(" ensure")
                            || cmd.contains(" ensure-all")
                            || cmd.contains(" watchdog")))
                {
                    return None; // 真有人在 ensure，busy
                }
            }
        }
        if pid <= 0 && tries < 4 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }
        recycle_lock_dir(&dir, "owner", &owner);
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
fn ensure_backoff_active(ctx: &Ctx) -> bool {
    let text = read_lossy(&ctx.data.join("run/.ensure_backoff"));
    let next = first_field_i64(&text);
    if next <= 0 {
        return false;
    }
    let now = uptime();
    now < next && next - now <= 60
}
fn ensure_backoff_delay(fail: i64) -> i64 {
    if fail >= 3 {
        60
    } else if fail >= 2 {
        30
    } else {
        15
    }
}
fn ensure_backoff_record(ctx: &Ctx, success: bool) {
    let path = ctx.data.join("run/.ensure_backoff");
    if success {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let text = read_lossy(&path);
    let mut f = text.split_whitespace();
    let _next = f.next();
    let fail: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0) + 1;
    let _ = write_text(
        &path,
        &format!("{} {}\n", uptime() + ensure_backoff_delay(fail), fail),
    );
}

enum StartLock {
    Acquired(OwnedDirLock),
    Busy,
}
/// 启动单飞锁（r69）：owner="<pid> <uptime>"，owner 已死或龄>90s
/// 回收；抢不到者等守护起来（约 20s）后按 busy 返回，不并发第二份。
fn start_lock_acquire(ctx: &Ctx) -> StartLock {
    let dir = ctx.data.join("run/.daemon_start.lock");
    let content = format!("{} {}\n", std::process::id(), uptime());
    let mut wait = 0;
    let mut noowner = 0;
    let mut iter = 0;
    loop {
        if let Some(l) = try_mkdir_lock(&dir, "owner", &content) {
            return StartLock::Acquired(l);
        }
        iter += 1;
        if iter > 120 {
            return StartLock::Busy;
        }
        let owner = read_lossy(&dir.join("owner"));
        let mut f = owner.split_whitespace();
        let pid: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let at: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if pid <= 0 || at <= 0 {
            noowner += 1;
            if noowner < 10 {
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
        } else {
            noowner = 0;
        }
        let age = uptime() - at;
        if pid <= 0 || !pid_alive(pid) || at <= 0 || age > 90 || age < 0 {
            recycle_lock_dir(&dir, "owner", &owner);
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }
        if current_daemon_ok(ctx) {
            return StartLock::Busy;
        }
        wait += 1;
        if wait >= 40 {
            return StartLock::Busy;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

// ================= 清链（clear_chain_shell 等价） =================

fn own_chain(name: &str, customs: &[String]) -> bool {
    if name.starts_with("NORA_")
        && name.len() > 5
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return true;
    }
    customs.iter().any(|c| {
        !c.is_empty()
            && (name == c
                || name == format!("{c}_t")
                || name == format!("{c}_n")
                || name.starts_with(&format!("{c}_")))
    })
}
fn custom_chains(ctx: &Ctx) -> Vec<String> {
    let cfg = Cfg::load(ctx);
    ["IPBLK_CHAIN4", "IPBLK_CHAIN6"]
        .iter()
        .map(|k| cfg.get(k))
        .filter(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect()
}
#[derive(Clone, Debug, PartialEq)]
struct Residual {
    bin: String,
    table: String,
    chain: String,
    jump: bool,
}
/// 解析 iptables -S 输出残留：-N 自家链声明 + OUTPUT/INPUT 跳转。
fn parse_residual(bin: &str, table: &str, text: &str, customs: &[String]) -> Vec<Residual> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 && f[0] == "-N" && own_chain(f[1], customs) {
            out.push(Residual {
                bin: bin.into(),
                table: table.into(),
                chain: f[1].into(),
                jump: false,
            });
        } else if f.len() >= 4 && f[0] == "-A" && (f[1] == "OUTPUT" || f[1] == "INPUT") {
            for i in 2..f.len().saturating_sub(1) {
                if f[i] == "-j" && own_chain(f[i + 1], customs) {
                    out.push(Residual {
                        bin: bin.into(),
                        table: table.into(),
                        chain: f[i + 1].into(),
                        jump: true,
                    });
                }
            }
        }
    }
    out
}
fn iptables_argv(bin: &str, table: &str, rest: &[&str]) -> Vec<String> {
    let mut v = vec![
        bin.to_string(),
        "-w".into(),
        "2".into(),
        "-t".into(),
        table.into(),
    ];
    v.extend(rest.iter().map(|s| s.to_string()));
    v
}
fn chain_residual(ctx: &Ctx) -> Vec<Residual> {
    let customs = custom_chains(ctx);
    let mut out: Vec<Residual> = Vec::new();
    for bin in ["iptables", "ip6tables"] {
        if crate::util::look_path(bin).is_none() {
            continue;
        }
        for table in ["filter", "mangle"] {
            let (rc, text, _) =
                run_bounded(ctx, &iptables_argv(bin, table, &["-S"]), 5, true, None, &[]);
            if rc == 0 {
                for r in parse_residual(bin, table, &text, &customs) {
                    if !out.contains(&r) {
                        out.push(r);
                    }
                }
            }
        }
    }
    out
}
fn residual_lines(res: &[Residual]) -> Vec<String> {
    res.iter()
        .map(|r| {
            if r.jump {
                format!("{}/{}:jump->{}", r.bin, r.table, r.chain)
            } else {
                format!("{}/{}:{}", r.bin, r.table, r.chain)
            }
        })
        .collect()
}
fn chain_gone(ctx: &Ctx) -> bool {
    chain_residual(ctx).is_empty()
}
/// 清全部自家链。r173 中低端/临时 root 重写: 旧版每 hook 一次
/// -S、每 pass 全表残留扫描 (含从不用的 nat), vivo 上 iptables
/// 单条数百 ms, 25s 时限内清不完 -> stop failed: chain still
/// hooked, 守护已死链还挂着。新版每 bin/table 只 -S 一次, 同
/// 一份输出解析全部跳转 (含非 OUTPUT/INPUT 引用, 旧版漏删致
/// 链删不掉) 与自家链声明, 删跳转->flush->删链; 最多 3 pass。
fn clear_chain_shell(ctx: &Ctx) {
    let customs = custom_chains(ctx);
    let deadline = uptime() + 40;
    for _pass in 0..3 {
        if uptime() >= deadline {
            break;
        }
        let mut any = false;
        for bin in ["iptables", "ip6tables"] {
            if crate::util::look_path(bin).is_none() {
                continue;
            }
            for table in ["mangle", "filter"] {
                if uptime() >= deadline {
                    break;
                }
                let (rc, text, _) =
                    run_bounded(ctx, &iptables_argv(bin, table, &["-S"]), 8, true, None, &[]);
                if rc != 0 {
                    continue;
                }
                let mut jumps: Vec<Vec<String>> = Vec::new();
                let mut chains: Vec<String> = Vec::new();
                for line in text.lines() {
                    if line.contains('"') {
                        continue;
                    }
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() >= 2 && f[0] == "-N" && own_chain(f[1], &customs) {
                        chains.push(f[1].to_string());
                    } else if f.len() >= 4 && f[0] == "-A" {
                        for i in 2..f.len().saturating_sub(1) {
                            if f[i] == "-j" && own_chain(f[i + 1], &customs) {
                                jumps.push(f[1..].iter().map(|s| s.to_string()).collect());
                                break;
                            }
                        }
                    }
                }
                if jumps.is_empty() && chains.is_empty() {
                    continue;
                }
                any = true;
                // 删跳转 (同 spec 可能重复挂, 删到失败为止上限 8)
                for spec in &jumps {
                    for _ in 0..8 {
                        if uptime() >= deadline {
                            break;
                        }
                        let mut args = iptables_argv(bin, table, &["-D"]);
                        args.extend(spec.iter().cloned());
                        let (drc, _, _) = run_bounded(ctx, &args, 5, false, None, &[]);
                        if drc != 0 {
                            break;
                        }
                    }
                }
                for chain in &chains {
                    let _ = run_bounded(
                        ctx,
                        &iptables_argv(bin, table, &["-F", chain]),
                        5,
                        false,
                        None,
                        &[],
                    );
                }
                let mut by_len = chains.clone();
                by_len.sort_by(|a, b| b.len().cmp(&a.len()));
                for chain in &by_len {
                    let _ = run_bounded(
                        ctx,
                        &iptables_argv(bin, table, &["-X", chain]),
                        5,
                        false,
                        None,
                        &[],
                    );
                }
            }
        }
        if !any || chain_gone(ctx) {
            break;
        }
    }
}

// ================= stop / start 守护 =================

/// stop_daemon：维护标志 → --stop → 等 → TERM → 等 → KILL 阶梯，
/// 最后清 IP 层+全部自家链并验链，验不过如实报错（不假成功）。
/// ENABLED=1 时（restart 间隙）最后 iprev-guard 收敛 443 兜底；
/// ENABLED=0 绝不调 guard（会把 443 REJECT 装回来）。
fn stop_daemon_fast(ctx: &Ctx) -> Result<(), String> {
    maintain_set(ctx);
    let pids = daemon_pids(ctx);
    for pid in &pids {
        unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGTERM) };
    }
    if !pids.is_empty() && !wait_pids_gone(&pids, 15) {
        let pids2 = daemon_pids(ctx);
        for pid in &pids2 {
            unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGKILL) };
        }
        wait_pids_gone(&pids2, 5);
    }
    let left = daemon_pids(ctx);
    if !left.is_empty() {
        return Err(format!("daemon still running after fast stop (pids={})",
            left.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")));
    }
    let _ = std::fs::remove_file(ctx.pidfile());
    Ok(())
}
fn stop_daemon(ctx: &Ctx) -> Result<(), String> {
    maintain_set(ctx);
    if ensure_bin_exec(ctx) {
        let argv = vec![ctx.bin.to_string_lossy().into_owned(), "--stop".to_string()];
        let (rc, _out, timed_out) = run_bounded(ctx, &argv, 30, true, None, &[]);
        if timed_out {
            append_daemon_log(
                ctx,
                &format!(
                    "{} watchdog: daemon --stop timed out rc={rc}, escalating",
                    now_stamp()
                ),
            );
        }
    }
    if !wait_stopped(ctx, 25) {
        for pid in daemon_pids(ctx) {
            unsafe { crate::sys::kill(pid as i32, crate::sys::SIGTERM) };
        }
        if !wait_stopped(ctx, 15) {
            let pids = daemon_pids(ctx);
            for pid in &pids {
                unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGKILL) };
            }
            wait_pids_gone(&pids, 10);
        }
    }
    let left = daemon_pids(ctx);
    if !left.is_empty() {
        return Err(format!(
            "daemon still running after forced stop (pids={})",
            left.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    iprev_callback(ctx, &["iprev-off"], 120);
    clear_chain_shell(ctx);
    // 清链期间守护被看护拉回/自愈重装链：再杀一轮再清，最多三轮
    let mut round = 0;
    while !chain_gone(ctx) && round < 3 {
        round += 1;
        maintain_set(ctx);
        let pids = daemon_pids(ctx);
        for pid in &pids {
            unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGTERM) };
        }
        if !wait_stopped(ctx, 10) {
            let pids2 = daemon_pids(ctx);
            for pid in &pids2 {
                unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGKILL) };
            }
            wait_pids_gone(&pids2, 10);
        }
        clear_chain_shell(ctx);
    }
    let (sp, _, _) = pidfile(ctx);
    if sp > 0 && !daemon_pid_owned(ctx, sp) {
        let _ = std::fs::remove_file(ctx.pidfile());
    } else if daemon_pids(ctx).is_empty() {
        let _ = std::fs::remove_file(ctx.pidfile());
    }
    let res = chain_residual(ctx);
    if !res.is_empty() {
        return Err(format!(
            "chain still hooked after cleanup: {}",
            residual_lines(&res).join(" ")
        ));
    }
    if Cfg::load(ctx).enabled() {
        iprev_callback(ctx, &["iprev-guard"], 30);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum StartOutcome {
    Started(i64),
    Already,
    Busy,
    Disabled,
}
fn start_daemon(ctx: &Ctx) -> Result<StartOutcome, String> {
    match start_lock_acquire(ctx) {
        StartLock::Busy => {
            // 别人正在启动：守护已起来算成功；等满仍没起来报 Busy，
            // 由持锁者/下轮 ensure 收尾（ensure 映射 ok busy，显式
            // start/restart 如实报错，不假成功）。
            if current_daemon_ok(ctx) {
                Ok(StartOutcome::Already)
            } else {
                eprintln!("busy: another ensure is starting the daemon");
                Ok(StartOutcome::Busy)
            }
        }
        StartLock::Acquired(_lock) => start_daemon_inner(ctx),
    }
}
fn start_daemon_inner(ctx: &Ctx) -> Result<StartOutcome, String> {
    if !Cfg::load(ctx).enabled() {
        eprintln!("disabled: ENABLED=0, not starting daemon");
        return Ok(StartOutcome::Disabled);
    }
    maintain_clear(ctx);
    // 判活前置：恰好 1 个 current 且 0 个 stale 直接返回，不轮转
    // 日志（运行中守护 fd 指向旧 inode 面板看不到新日志）、不动任何东西
    let all = daemon_pids(ctx);
    let mut cur = 0;
    let mut stale = false;
    for p in &all {
        if daemon_pid_is_current(ctx, *p) {
            cur += 1;
        } else {
            stale = true;
        }
    }
    if cur == 1 && !stale {
        return Ok(StartOutcome::Already);
    }
    // 日志保留 3 轮
    let log = ctx.data.join("log/daemon.log");
    let rot = |from: &str, to: &str| {
        let f = crate::paths::data_path(&ctx.data, from);
        if f.exists() {
            let _ = std::fs::rename(&f, crate::paths::data_path(&ctx.data, to));
        }
    };
    rot("daemon.log.2", "daemon.log.3");
    rot("daemon.log.1", "daemon.log.2");
    if file_size(&log) > 0 {
        let _ = std::fs::rename(&log, ctx.data.join("log/daemon.log.1"));
    }
    // r111: 守护立即启动不等名单（rules=0 也先挂链，lists-ensure
    // 后台补云更新，名单落盘后热重载），不再干等下载。
    let mut lists_n = parse_i64(
        kv_file(&ctx.data.join("run/counts.env"))
            .get("block")
            .map(|s| s.as_str())
            .unwrap_or(""),
    );
    if lists_n < 1000 && file_size(&ctx.listdir.join("blocklist.txt")) >= 20000 {
        lists_n = 1000;
    }
    if lists_n >= 1000 {
        append_daemon_log(
            ctx,
            &format!(
                "{} start: lists ready lines={lists_n}, starting daemon now",
                now_stamp()
            ),
        );
    } else {
        append_daemon_log(ctx, &format!("{} start: lists short lines={lists_n} (<1000), starting daemon now (rules=0 until cloud lists arrive, hot reload on arrival; lists-ensure runs in background)", now_stamp()));
    }
    // cgroup 迁移 + 名单补拉后台跑（fork 内部任务，不解析 shell）
    if fork_task(ctx, ForkTask::ShieldLater, None).is_none() {
        let _ = spawn_adblock(ctx, &["daemon-shield-later"], None);
    }
    if fork_task(ctx, ForkTask::ListsEnsure, None).is_none() {
        let _ = spawn_adblock(ctx, &["lists-ensure"], None);
    }
    if !ensure_bin_exec(ctx) {
        return Err(format!(
            "binary missing or not executable: {}",
            ctx.bin.display()
        ));
    }
    cfg_merge(ctx);
    if !all.is_empty() {
        let (_, _, pv) = pidfile(ctx);
        eprintln!(
            "restarting stale daemon (pids={}, pidfile_version={}, binary={})",
            all.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            pv,
            binary_version(ctx)
        );
        stop_daemon(ctx).map_err(|_| "cannot stop stale daemon".to_string())?;
    }
    let bv = binary_version(ctx);
    let (mv, _) = module_prop(ctx);
    if !mv.is_empty() && !bv.is_empty() && bv != mv {
        append_daemon_log(
            ctx,
            &format!(
                "{} start: warn version binary={bv} module={mv} (continuing)",
                now_stamp()
            ),
        );
    }
    // 抖音商城/订单保险丝（幂等，启动前跑一遍）：本 exe legacy
    // ecom-guard 子命令 self-exec，不再 spawn ecom-guard.sh。
    {
        let argv = self_argv(
            ctx,
            &[
                "ecom-guard",
                &ctx.listdir.to_string_lossy(),
                &ctx.data.to_string_lossy(),
            ],
        );
        let _ = run_bounded(ctx, &argv, 30, false, Some(&log), &[]);
    }
    // 起之前清残留（ps 里看不到、端口还占着那种）
    let old = daemon_pids(ctx);
    let port_busy = port_listening(ctx);
    if !old.is_empty() || port_busy {
        append_daemon_log(
            ctx,
            &format!(
                "{} start: cleaning old (pids={}, port_busy={})",
                now_stamp(),
                old.iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
                if port_busy { "yes" } else { "no" }
            ),
        );
        for p in &old {
            unsafe { crate::sys::kill(*p as i32, crate::sys::SIGKILL) };
        }
        if !old.is_empty() {
            wait_pids_gone(&old, 15);
        }
        for _ in 0..30 {
            if !port_listening(ctx) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if port_listening(ctx) {
            append_daemon_log(
                ctx,
                &format!(
                    "{} start: warn port still busy after 3s, trying anyway",
                    now_stamp()
                ),
            );
            append_daemon_log(
                ctx,
                &format!(
                    "{} start: port owner={}（若是别的模块/应用在听，改 config 的 PANEL_PORT）",
                    now_stamp(),
                    panel_port_owner(ctx)
                ),
            );
        }
        let _ = std::fs::remove_file(ctx.pidfile());
    }
    let _ = std::fs::write(ctx.data.join("log/daemon.stderr"), b"");
    // 走本 exe daemon-run 子命令启动（entry.rs，单飞锁/轮转/崩溃
    // 史与 daemon-run.sh 同口径），退出码/信号写进 daemon.log。
    let argv = self_argv(
        ctx,
        &[
            "daemon-run",
            &ctx.bin.to_string_lossy(),
            &log.to_string_lossy(),
            &ctx.data.join("log/daemon.stderr").to_string_lossy(),
        ],
    );
    if spawn_detached(ctx, &argv, None, &[]).is_none() {
        return Err("failed to spawn daemon-run".to_string());
    }
    // 启动成功只认归属校验（日志旧 pid/端口被占不作证据）；等 20 秒，
    // pidfile 廉价轮询 + 约 2 秒一次全扫（装规则/等 xtables 锁迟到）
    for i in 0..80 {
        let mut live = current_pid(ctx);
        if live == 0 && i % 8 == 7 {
            live = daemon_pids(ctx).first().copied().unwrap_or(0);
        }
        if live > 0 {
            let (pf_pid, _, _) = pidfile(ctx);
            if pf_pid == 0 {
                pidfile_repair(ctx, live);
            }
            let _ = std::fs::remove_file(ctx.data.join("run/.daemon_down"));
            // 按档位收敛 443（mode1 撤 guard 兜底、mode2 保持守卫）
            iprev_callback(ctx, &["iprev-guard"], 30);
            return Ok(StartOutcome::Started(live));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let err1 = read_lossy(&ctx.data.join("log/daemon.stderr"))
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .to_string();
    let _ = write_text(
        &ctx.data.join("run/.daemon_down"),
        &format!(
            "at={}\nreason=daemon did not start in 20s {}\n",
            now_stamp(),
            err1
        ),
    );
    if err1.contains("address already in use") || err1.contains("EADDRINUSE") {
        eprintln!("error: 面板端口被占用（bind 失败）: {err1}");
        eprintln!(
            "hint: 先 adblock.sh stop 再 start；仍占用就跑 adblock.sh panel-doctor 看 port_owner"
        );
    } else if !err1.is_empty() {
        eprintln!("error: 守护启动失败，stderr 首行: {err1}");
    }
    Err(format!(
        "daemon did not start (pid={}, binary_version={}, log_version={})",
        current_pid(ctx),
        bv,
        latest_started_version(ctx)
    ))
}
fn latest_started_version(ctx: &Ctx) -> String {
    let mut ver = String::new();
    for suffix in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        for line in read_lossy(&crate::paths::data_path(&ctx.data, suffix)).lines() {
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
    ver
}

// ================= ensure / ensure-all =================

fn ensure_internal(ctx: &Ctx) -> i32 {
    if maintain_active(ctx) {
        println!("ok maintain");
        return 0;
    }
    let cfg = Cfg::load(ctx);
    if cfg.enabled() && daemon_fast_ok(ctx) {
        ensure_backoff_record(ctx, true);
        println!("ok");
        return 0;
    }
    let Some(_lock) = ensure_lock_acquire(ctx) else {
        println!("ok busy");
        return 0;
    };
    let cfg = Cfg::load(ctx);
    if cfg.enabled() && daemon_fast_ok(ctx) {
        ensure_backoff_record(ctx, true);
        println!("ok");
        return 0;
    }
    if cfg.enabled() && ensure_backoff_active(ctx) {
        println!("ok backoff");
        return 0;
    }
    if !cfg.enabled() {
        println!("ok disabled");
        return 0;
    }
    if current_daemon_ok(ctx) {
        let (_, _, pv) = pidfile(ctx);
        let bv = binary_version(ctx);
        if !pv.is_empty() && !bv.is_empty() && pv != bv {
            append_daemon_log(
                ctx,
                &format!(
                    "{} stale daemon: running={pv} binary={bv} - restarting",
                    now_stamp()
                ),
            );
            let _ = stop_daemon(ctx);
            return match start_daemon(ctx) {
                Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {
                    ensure_backoff_record(ctx, true);
                    println!("ok");
                    0
                }
                Ok(StartOutcome::Busy) => {
                    println!("ok busy");
                    0
                }
                Ok(StartOutcome::Disabled) => {
                    println!("ok disabled");
                    0
                }
                Err(e) => {
                    ensure_backoff_record(ctx, false);
                    println!("error: ensure failed (stale restart): {e}");
                    1
                }
            };
        }
        ensure_backoff_record(ctx, true);
        println!("ok");
        return 0;
    }
    match start_daemon(ctx) {
        Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {
            ensure_backoff_record(ctx, true);
            println!("ok");
            0
        }
        Ok(StartOutcome::Busy) => {
            println!("ok busy");
            0
        }
        Ok(StartOutcome::Disabled) => {
            println!("ok disabled");
            0
        }
        Err(e) => {
            ensure_backoff_record(ctx, false);
            println!("error: ensure failed: {e}");
            1
        }
    }
}
pub fn ensure_cmd() -> i32 {
    ensure_internal(&Ctx::new())
}

fn ensure_all_inner(ctx: &Ctx) -> i32 {
    if !Cfg::load(ctx).enabled() {
        return 0;
    }
    cloud_recover_stale(ctx);
    let stamp = ctx.data.join("run/.ensure_all");
    let last = read_stamp_i64(&stamp);
    let now = uptime();
    let age = now - last;
    // 节流分档：守护在跑 120s 防抖，未运行 15s 重试
    if (0..15).contains(&age) {
        return 0;
    }
    if (0..120).contains(&age) && is_running(ctx).0 {
        return 0;
    }
    let _ = write_text(&stamp, &format!("{now}\n"));
    logs_gate(ctx);
    let (running, _) = is_running(ctx);
    if !running {
        match start_daemon(ctx) {
            Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {
                let pid = current_pid(ctx);
                let _ = std::fs::remove_file(ctx.data.join("run/.daemon_down"));
                append_daemon_log(
                    ctx,
                    &format!("{} ensure-all: 守护已拉起 pid={pid}", now_stamp()),
                );
                iprev_reapply_bg(ctx);
                iprev_callback(ctx, &["iprev-guard"], 30);
            }
            Ok(StartOutcome::Busy) => {
                append_daemon_log(
                    ctx,
                    &format!(
                        "{} ensure-all: another ensure is starting the daemon (busy)",
                        now_stamp()
                    ),
                );
            }
            _ => {
                let _ = write_text(
                    &ctx.data.join("run/.daemon_down"),
                    &format!("at={}\nreason=ensure start failed\n", now_stamp()),
                );
                append_daemon_log(
                    ctx,
                    &format!(
                        "{} ensure-all: 守护拉起失败（15 秒后面板/看护重试，见 daemon.stderr）",
                        now_stamp()
                    ),
                );
            }
        }
    } else {
        let _ = std::fs::remove_file(ctx.data.join("run/.daemon_down"));
    }
    lists_ensure(ctx);
    // 档位 2 且名单够长而 IP 层未灌（apply off/error/0）：后台重灌
    let ip_stamp = ctx.data.join("run/.ensure_iprev");
    let mut il = read_stamp_i64(&ip_stamp);
    if now - il < 0 {
        il = 0;
    }
    let block_ready = file_size(&ctx.listdir.join("blocklist.txt")) >= 20000;
    if Cfg::load(ctx).ipblk_mode() == 2 && block_ready && now - il >= 120 {
        let apply = kv_file(&ctx.data.join("run/ipblk.apply"));
        let class = apply.get("state_class").cloned().unwrap_or_default();
        let applied = parse_i64(apply.get("applied_total").map(|s| s.as_str()).unwrap_or(""));
        if class == "off" || class == "error" || applied <= 0 {
            let _ = write_text(&ip_stamp, &format!("{now}\n"));
            append_daemon_log(
                ctx,
                &format!(
                    "{} ensure-all: IP 层未灌（state_class={}），后台 ensure 重灌",
                    now_stamp(),
                    if class.is_empty() {
                        "none".to_string()
                    } else {
                        class
                    }
                ),
            );
            iprev_reapply_bg(ctx);
        }
    }
    0
}
pub fn ensure_all_cmd() -> i32 {
    let ctx = Ctx::new();
    let Some(_lock) = ensure_lock_acquire(&ctx) else {
        println!("ok");
        return 0;
    };
    let rc = ensure_all_inner(&ctx);
    println!("ok");
    rc
}

// ================= start / stop 命令 =================

/// 电源锁（r163）：总开关关→开守护不起来根因是启停竞态——stop
/// detached 后要跑几十秒（--stop 等待+清链+iprev-off），期间点开
/// 的 start 看到守护还在跑就 Already 返回，随后 stop 把守护杀掉、
/// 还把 ENABLED 写回 0，没人再拉。start/stop/apply-enabled 共用
/// 一把串行锁：后到的等先到的做完，再按最新 ENABLED 收敛。
/// owner="<pid> <epoch> <token>"，owner 已死或龄>600s 才回收；
/// 活着就等（stop 最坏几分钟），上限约 300s 后报错不假成功。
fn power_lock_stale(pid: i64, at: i64, now: i64, alive: bool) -> bool {
    pid <= 0 || !alive || at <= 0 || now - at > 600 || now < at
}
fn power_lock_acquire(ctx: &Ctx) -> Option<OwnedDirLock> {
    let dir = ctx.data.join("run/.power.lock");
    let content = format!("{} {} {}\n", std::process::id(), epoch(), token());
    for i in 0..1200 {
        if let Some(l) = try_mkdir_lock(&dir, "owner", &content) {
            return Some(l);
        }
        let owner = read_lossy(&dir.join("owner"));
        let mut f = owner.split_whitespace();
        let pid: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let at: i64 = f.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        if pid == std::process::id() as i64 {
            // 同进程重入不该发生（内部路径不走 cmd 包装），当 busy 防死锁
            return None;
        }
        if power_lock_stale(pid, at, epoch(), pid > 0 && pid_alive(pid)) {
            if pid <= 0 && i < 10 {
                // owner 还没写完，给写窗口
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }
            recycle_lock_dir(&dir, "owner", &owner);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    None
}

/// 面板总开关收敛（r163）：set 已同步写好 ENABLED，这里持电源锁
/// 按 config 最新值启/停；做完复读，期间又被拨动就再收敛一轮，
/// 保证最终状态=最后一次拨动，不被慢 stop 覆盖。
pub fn apply_enabled_cmd() -> i32 {
    let ctx = Ctx::new();
    let Some(_lock) = power_lock_acquire(&ctx) else {
        eprintln!("error: power busy (another start/stop in progress)");
        return 1;
    };
    let mut rc = 0;
    for _ in 0..6 {
        let want = Cfg::load(&ctx).enabled();
        append_daemon_log(
            &ctx,
            &format!(
                "{} apply-enabled: converge to ENABLED={}",
                now_stamp(),
                if want { 1 } else { 0 }
            ),
        );
        rc = if want {
            match start_daemon(&ctx) {
                Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {
                    let mode = Cfg::load(&ctx).ipblk_mode();
                    if mode_converge(&ctx, mode) {
                        0
                    } else {
                        eprintln!("error: daemon started but mode-converge {mode} failed");
                        1
                    }
                }
                Ok(StartOutcome::Busy) => {
                    // ensure 正在拉：等它起来，起不来下一轮重试
                    let mut up = false;
                    for _ in 0..40 {
                        if current_daemon_ok(&ctx) {
                            up = true;
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                    if up {
                        0
                    } else {
                        eprintln!("error: start busy and daemon not up");
                        1
                    }
                }
                Ok(StartOutcome::Disabled) => 0, // config 已被拨回 0，下一轮收敛
                Err(e) => {
                    eprintln!("error: start failed: {e}");
                    1
                }
            }
        } else {
            match stop_daemon(&ctx) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: stop failed: {e}");
                    1
                }
            }
        };
        if Cfg::load(&ctx).enabled() == want {
            break;
        }
    }
    if rc == 0 {
        println!("ok");
    }
    rc
}

pub fn start_cmd() -> i32 {
    let ctx = Ctx::new();
    let Some(_power) = power_lock_acquire(&ctx) else {
        println!("error: power busy (another start/stop in progress)");
        return 1;
    };
    if !cfg_write(&ctx, &[("ENABLED", "1")]) {
        println!("error: save config failed");
        return 1;
    }
    match start_daemon(&ctx) {
        Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {
            let mode = Cfg::load(&ctx).ipblk_mode();
            if !mode_converge(&ctx, mode) {
                println!("error: daemon started but mode-converge {mode} failed (see daemon.log)");
                return 1;
            }
            println!("ok");
            0
        }
        Ok(StartOutcome::Busy) => {
            println!(
                "error: start failed (another ensure is starting the daemon, not verified running)"
            );
            1
        }
        _ => {
            let bv = binary_version(&ctx);
            let (mv, _) = module_prop(&ctx);
            eprintln!("error: start failed");
            if !bv.is_empty() && !mv.is_empty() && bv != mv {
                eprintln!("error: 二进制与 module.prop 版本不一致（binary={bv} module={mv}），需对齐版本号：把 module.prop 的 version 改成 {bv}，或换成 {mv} 的 nora-adblockd");
                eprintln!(
                    "hint: 只改 module.prop 不改二进制会一直起不来；doctor 里看 version_alignment"
                );
            } else {
                eprintln!(
                    "error: 守护进程没能起来（看 daemon.log 末尾，或执行 adblock.sh doctor）"
                );
            }
            1
        }
    }
}
pub fn stop_cmd() -> i32 {
    let ctx = Ctx::new();
    let Some(_power) = power_lock_acquire(&ctx) else {
        println!("error: power busy (another start/stop in progress)");
        return 1;
    };
    if !cfg_write(&ctx, &[("ENABLED", "0")]) {
        println!("error: save config failed");
        return 1;
    }
    match stop_daemon(&ctx) {
        Ok(()) => {
            println!("ok");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            println!("error: daemon did not stop");
            1
        }
    }
}
/// force-stop：升级专用，只停进程/清链，不改 ENABLED。
pub fn force_stop_cmd() -> i32 {
    let ctx = Ctx::new();
    match stop_daemon(&ctx) {
        Ok(()) => {
            println!("ok");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            println!("error: daemon did not stop");
            1
        }
    }
}

// ================= restart / force-restart =================

fn restart_result_body(
    ok: bool,
    error: &str,
    pid: i64,
    pidfile_ver: &str,
    binary_ver: &str,
    module_ver: &str,
    running_ver: &str,
    note: Option<&str>,
    exe: Option<&str>,
    at: &str,
) -> String {
    let mut s = String::new();
    if ok {
        s.push_str("ok=1\n");
    } else {
        s.push_str(&format!("ok=0\nerror={error}\n"));
    }
    s.push_str(&format!(
        "pid={}\npidfile_version={pidfile_ver}\nbinary_version={binary_ver}\nmodule_version={module_ver}\nrunning_version={running_ver}\n",
        if pid > 0 { pid.to_string() } else { String::new() }
    ));
    if let Some(n) = note {
        s.push_str(&format!("note={n}\n"));
    }
    if let Some(e) = exe {
        s.push_str(&format!("exe={e}\n"));
    }
    s.push_str(&format!("at={at}\n"));
    s
}
fn write_restart_result(ctx: &Ctx, ok: bool, error: &str) {
    let (pid, _, pv) = pidfile(ctx);
    let bv = binary_version(ctx);
    let (mv, _) = module_prop(ctx);
    let cfg = Cfg::load(ctx);
    let (running_ver, mut note) = if ok && cfg.get_or("LOGGING", "1") == "0" {
        // LOGGING=0 日志无新 started 行，running 取 pidfile 版本
        let rv = if current_daemon_ok(ctx) {
            pv.clone()
        } else {
            String::new()
        };
        (rv, Some("log check skipped (LOGGING=0)".to_string()))
    } else {
        (latest_started_version(ctx), None)
    };
    if ok {
        let note_path = ctx.data.join("run/restart.note");
        if note_path.is_file() {
            note = Some(read_lossy(&note_path).trim_end().to_string());
            let _ = std::fs::remove_file(&note_path);
        }
    }
    let exe = if ok {
        let rp = current_pid(ctx);
        Some(if rp > 0 {
            std::fs::read_link(format!("/proc/{rp}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        })
    } else {
        None
    };
    let body = restart_result_body(
        ok,
        error,
        pid,
        &pv,
        &bv,
        &mv,
        &running_ver,
        note.as_deref(),
        exe.as_deref(),
        &now_stamp(),
    );
    let _ = write_text(&ctx.data.join("run/restart.result"), &body);
}

/// restart_verify：exe/pidfile 版本/二进制/module.prop 全一致才算
/// 成功；started 日志行迟到只记 restart.note 不判死（装 15 万规则
/// 可超 30s）。失败原因返回 Err(说明)。
fn restart_verify(ctx: &Ctx) -> Result<(), String> {
    let mut pid = 0i64;
    for i in 0..80 {
        let (p, _, _) = pidfile(ctx);
        if p > 0 && daemon_pid_owned(ctx, p) {
            pid = p;
            break;
        }
        if i % 8 == 7 {
            if let Some(first) = daemon_pids(ctx).first().copied() {
                pidfile_repair(ctx, first);
                let (p2, _, _) = pidfile(ctx);
                if p2 > 0 {
                    pid = p2;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    if pid == 0 {
        let (p, _, _) = pidfile(ctx);
        pid = p;
    }
    if pid <= 0 {
        return Err("no pidfile after start (waited 20s)".to_string());
    }
    let exe_raw = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe = exe_raw
        .strip_suffix(" (deleted)")
        .unwrap_or(&exe_raw)
        .to_string();
    if !exe_owned(ctx, &exe) {
        return Err(format!("exe mismatch: {exe_raw} != {}", ctx.bin.display()));
    }
    if !pid_alive(pid) {
        return Err(format!("daemon not alive: pid={pid} exe={exe}"));
    }
    let bv = binary_version(ctx);
    let (mv, _) = module_prop(ctx);
    let (_, _, pv) = pidfile(ctx);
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
    // exe md5 与模块二进制一致（读不到跳过，shell 同口径）
    let md5_of = |path: &str| -> String {
        let argv = vec!["md5sum".to_string(), path.to_string()];
        let (rc, out, _) = run_bounded(ctx, &argv, 10, true, None, &[]);
        if rc == 0 {
            out.split_whitespace().next().unwrap_or("").to_string()
        } else {
            String::new()
        }
    };
    let emd5 = md5_of(&format!("/proc/{pid}/exe"));
    if !emd5.is_empty() {
        let bmd5 = md5_of(&ctx.bin.to_string_lossy());
        if !bmd5.is_empty() && emd5 != bmd5 {
            return Err(format!("exe md5 mismatch: running={emd5} module={bmd5}"));
        }
    }
    let _ = std::fs::remove_file(ctx.data.join("run/restart.note"));
    let cfg = Cfg::load(ctx);
    if cfg.get_or("LOGGING", "1") == "0" {
        return Ok(());
    }
    let wait_s = {
        let w = parse_i64(&cfg.get_or("RESTART_LOG_WAIT", "120"));
        if w > 0 {
            w
        } else {
            120
        }
    };
    for _ in 0..wait_s {
        let rv = latest_started_version(ctx);
        if !rv.is_empty() && rv == bv {
            return Ok(());
        }
        if !pid_alive(pid) {
            return Err(format!("daemon died during verify: pid={pid} log={rv}"));
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let rv = latest_started_version(ctx);
    eprintln!(
        "restart ok (log late): started line not written after {wait_s}s but pid={pid} alive, exe={exe}, binary={bv} module={mv} pidfile={pv}, log_version={}",
        if rv.is_empty() { "<none>".to_string() } else { rv.clone() }
    );
    let _ = write_text(
        &ctx.data.join("run/restart.note"),
        &format!(
            "log late: started line missing after {wait_s}s; pid={pid} alive, exe+versions ok, log_version={}\n",
            if rv.is_empty() { "<none>".to_string() } else { rv }
        ),
    );
    Ok(())
}

enum RestartLock {
    Acquired(OwnedDirLock),
    Busy(i64),
    Failed,
}
/// restart 锁 token 化：.restart.lock/{pid,at,token}，stale 阈值
/// 900s（verify 最长等日志 120s+停/启），holder 活着永不抢。
fn restart_lock_acquire(ctx: &Ctx) -> RestartLock {
    let dir = ctx.data.join("run/.restart.lock");
    let tok = token();
    let write_files = |dir: &Path, tok: &str| {
        let _ = write_text(&dir.join("pid"), &format!("{}\n", std::process::id()));
        let _ = write_text(&dir.join("at"), &format!("{}\n", epoch()));
        let _ = write_text(&dir.join("token"), &format!("{tok}\n"));
    };
    if std::fs::create_dir_all(&ctx.data).is_ok() && std::fs::create_dir(&dir).is_ok() {
        write_files(&dir, &tok);
        return RestartLock::Acquired(OwnedDirLock {
            dir: dir.clone(),
            owner_file: dir.join("token"),
            content: format!("{tok}\n"),
        });
    }
    let at = read_stamp_i64(&dir.join("at"));
    let pid = read_stamp_i64(&dir.join("pid"));
    let stale = at <= 0 || epoch() - at >= 900 || pid <= 0 || !pid_alive(pid);
    if !stale {
        return RestartLock::Busy(pid);
    }
    let old_tok = read_lossy(&dir.join("token"));
    recycle_lock_dir(&dir, "token", &old_tok);
    if std::fs::create_dir(&dir).is_ok() {
        write_files(&dir, &tok);
        RestartLock::Acquired(OwnedDirLock {
            dir: dir.clone(),
            owner_file: dir.join("token"),
            content: format!("{tok}\n"),
        })
    } else {
        RestartLock::Failed
    }
}

pub fn restart_cmd(force: bool) -> i32 {
    let ctx = Ctx::new();
    if force {
        return force_restart(&ctx);
    }
    // 与总开关启停串行（r163），防 restart 与 apply-enabled 互杀
    let Some(_power) = power_lock_acquire(&ctx) else {
        println!("error: power busy (another start/stop in progress)");
        return 1;
    };
    // 普通 restart 不是显式开机动作：ENABLED=0 只停不拉并明确报错
    if !Cfg::load(&ctx).enabled() {
        let _ = stop_daemon(&ctx);
        write_restart_result(&ctx, false, "ENABLED=0: daemon stopped, not restarted");
        println!(
            "error: ENABLED=0, daemon stopped and not restarted (use set ENABLED 1 to turn on)"
        );
        return 1;
    }
    let _lock = match restart_lock_acquire(&ctx) {
        RestartLock::Acquired(l) => l,
        RestartLock::Busy(pid) => {
            println!(
                "busy: restart already running (pid={})",
                if pid > 0 { pid.to_string() } else { "?".into() }
            );
            return 0;
        }
        RestartLock::Failed => {
            println!("error: restart busy");
            return 1;
        }
    };
    let mut err = String::new();
    // r194: restart 快停: 只停守护不等清链/iprev (旧链 queue-
    // bypass 留着, 新守护 apply 重建接管), 消 19s 空窗截图
    // 守护未运行/队列0 (诊断2311)。显式 stop 仍走完整清链。
    if let Err(e) = stop_daemon_fast(&ctx) {
        // r173: 守护已死但链没清干净 (临时 root/中低端清链超时)
        // 不再中止 restart 留下"死守护+挂链"假死态; 新守护 apply
        // 会重建/接管自家链。守护还活着才如实中止。
        if e.contains("chain still hooked") && daemon_pids(&ctx).is_empty() {
            append_daemon_log(
                &ctx,
                &format!(
                    "{} restart: stop left chains hooked but daemon is dead ({e}); starting anyway, apply rebuilds chains",
                    now_stamp()
                ),
            );
        } else {
            err = format!("stop failed: {e}");
        }
    }
    if err.is_empty() {
        match start_daemon(&ctx) {
            Ok(StartOutcome::Started(_)) | Ok(StartOutcome::Already) => {}
            Ok(StartOutcome::Busy) => {
                err = "start failed: another ensure is starting the daemon".into()
            }
            Ok(StartOutcome::Disabled) => err = "start failed: ENABLED=0".into(),
            Err(e) => err = format!("start failed: {e}"),
        }
    }
    if err.is_empty() {
        match restart_verify(&ctx) {
            Ok(()) => {
                write_restart_result(&ctx, true, "");
                iprev_reapply_bg(&ctx);
                println!("ok");
                return 0;
            }
            Err(e) => err = format!("verify failed: {e}"),
        }
    }
    write_restart_result(&ctx, false, &err);
    println!("error: {err}");
    1
}

fn clear_dead_lock(ctx: &Ctx, dir: &Path, holder_name: &str) {
    if !dir.is_dir() {
        return;
    }
    let holder = read_lossy(&dir.join(holder_name));
    let pid = first_field_i64(&holder);
    if pid <= 0 || !pid_alive(pid) {
        recycle_lock_dir(dir, holder_name, &holder);
    }
    let _ = ctx;
}
fn force_restart(ctx: &Ctx) -> i32 {
    // 显式动作不查 ENABLED、不改 config；下次 ensure 仍受门。
    if unsafe { crate::sys::getuid() } != 0 {
        write_restart_result(
            ctx,
            false,
            "需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行",
        );
        println!("error: 需要 root：请在 KernelSU/APatch/Magisk 的 WebUI 中运行");
        return 1;
    }
    // 与 ensure/start 同一把启动锁；busy 也照常强制（shell 同口径），
    // 只释放自己拿到的锁。
    let _start_lock = match start_lock_acquire(ctx) {
        StartLock::Acquired(l) => Some(l),
        StartLock::Busy => None,
    };
    maintain_set(ctx);
    let pids = daemon_pids(ctx);
    for pid in &pids {
        unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGTERM) };
    }
    if !pids.is_empty() && !wait_pids_gone(&pids, 15) {
        let pids2 = daemon_pids(ctx);
        for pid in &pids2 {
            unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGKILL) };
        }
        wait_pids_gone(&pids2, 10);
    }
    let left = daemon_pids(ctx);
    if !left.is_empty() {
        let msg = format!(
            "old daemon still running: pids={}",
            left.iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
        write_restart_result(ctx, false, &msg);
        println!("error: {msg}");
        return 1;
    }
    let _ = std::fs::remove_file(ctx.pidfile());
    clear_dead_lock(ctx, &ctx.data.join("run/config.lock"), "holder");
    clear_dead_lock(ctx, &ctx.data.join("run/.cloud_update.lock"), "holder");
    clear_dead_lock(ctx, &ctx.data.join("run/.restart.lock"), "pid");
    for name in ["rules.env", "rules.meta", "restart.result"] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, name));
    }
    iprev_callback(ctx, &["iprev-off"], 120);
    clear_chain_shell(ctx);
    let mut round = 0;
    while !chain_gone(ctx) && round < 3 {
        round += 1;
        maintain_set(ctx);
        let pids = daemon_pids(ctx);
        for pid in &pids {
            unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGTERM) };
        }
        if !wait_stopped(ctx, 10) {
            let pids2 = daemon_pids(ctx);
            for pid in &pids2 {
                unsafe { crate::sys::kill(*pid as i32, crate::sys::SIGKILL) };
            }
            wait_pids_gone(&pids2, 10);
        }
        clear_chain_shell(ctx);
    }
    let res = chain_residual(ctx);
    if !res.is_empty() && !daemon_pids(ctx).is_empty() {
        let msg = format!(
            "chain still hooked after cleanup: {}",
            residual_lines(&res).join(" ")
        );
        write_restart_result(ctx, false, &msg);
        println!("error: {msg}");
        return 1;
    }
    if !res.is_empty() {
        // r173: 同 restart_cmd, 死守护+残链直接拉新守护重建,
        // 不留假死态 (rules.env 已删, 面板只剩 rules_env_missing)。
        append_daemon_log(
            ctx,
            &format!(
                "{} force-restart: chains still hooked but daemon dead ({}); spawning anyway",
                now_stamp(),
                residual_lines(&res).join(" ")
            ),
        );
    }
    maintain_clear(ctx);
    // 本 exe daemon-run 子命令 self-exec（entry.rs），不再 spawn
    // daemon-run.sh。
    let argv = self_argv(
        ctx,
        &[
            "daemon-run",
            &ctx.bin.to_string_lossy(),
            &ctx.data.join("log/daemon.log").to_string_lossy(),
            &ctx.data.join("log/daemon.stderr").to_string_lossy(),
        ],
    );
    if spawn_detached(ctx, &argv, None, &[]).is_none() {
        write_restart_result(ctx, false, "failed to spawn daemon-run");
        println!("error: failed to spawn daemon-run");
        return 1;
    }
    for _ in 0..80 {
        if current_daemon_ok(ctx) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    match restart_verify(ctx) {
        Ok(()) => {
            write_restart_result(ctx, true, "");
            iprev_reapply_bg(ctx);
            iprev_callback(ctx, &["iprev-guard"], 30);
            println!("ok");
            0
        }
        Err(e) => {
            let msg = format!("verify failed: {e}");
            write_restart_result(ctx, false, &msg);
            println!("error: {msg}");
            1
        }
    }
}

// ================= daemon-shield =================

/// 把守护迁到 system/uid_0 cgroup（不跟管理器前后台走被冻结）+
/// oom_score_adj -1000 防 lowmemorykiller。动手前验归属防 pid 复用
/// 误伤。返回 0 成功、1 pid 无效/不属于我们。
fn shield_internal(ctx: &Ctx) -> i32 {
    let (pid, _, _) = pidfile(ctx);
    if pid <= 0 || !Path::new(&format!("/proc/{pid}")).exists() {
        return 1;
    }
    if !daemon_pid_owned(ctx, pid) {
        return 1;
    }
    let mut migrated = String::new();
    for g in [
        "/sys/fs/cgroup/system/uid_0",
        "/sys/fs/cgroup/system",
        "/sys/fs/cgroup",
    ] {
        let procs = Path::new(g).join("cgroup.procs");
        if procs.is_file() && write_text(&procs, &format!("{pid}\n")) {
            migrated = g.to_string();
            break;
        }
    }
    for v in ["/dev/cpuset/tasks", "/dev/cpuctl/tasks"] {
        if Path::new(v).is_file() {
            let _ = write_text(Path::new(v), &format!("{pid}\n"));
        }
    }
    let _ = write_text(
        &PathBuf::from(format!("/proc/{pid}/oom_score_adj")),
        "-1000\n",
    );
    let cg = read_lossy(&PathBuf::from(format!("/proc/{pid}/cgroup"))).replace('\n', "|");
    if cg.contains("apps/uid_") {
        ipblk_log(
            ctx,
            &format!("shield: pid={pid} 仍在应用组（迁移失败，cgroup={cg}）"),
        );
    } else {
        ipblk_log(
            ctx,
            &format!(
                "shield: pid={pid} 已迁到 {}（cgroup={cg}）",
                if migrated.is_empty() {
                    "未知".to_string()
                } else {
                    migrated
                }
            ),
        );
    }
    0
}
fn shield_later_internal(ctx: &Ctx) -> i32 {
    for _ in 0..40 {
        if file_size(&ctx.pidfile()) > 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    shield_internal(ctx)
}
pub fn daemon_shield_cmd() -> i32 {
    let ctx = Ctx::new();
    let shield_rc = shield_internal(&ctx);
    // shell dispatch: nora_shield_daemon; ipblk_empty_guard auto。
    // 这里 guard 走 iprev-guard 回调（empty_guard + quic_guard fast，
    // 幂等）；shield 失败如实返回 1，不被 guard 成功掩盖。
    let guard_ok = iprev_callback(&ctx, &["iprev-guard"], 30);
    if shield_rc != 0 {
        eprintln!("error: daemon-shield failed (no owned daemon pid)");
        return 1;
    }
    if guard_ok {
        0
    } else {
        1
    }
}
pub fn daemon_shield_later_cmd() -> i32 {
    shield_later_internal(&Ctx::new())
}

// ================= minute-tick（夜间档位 + 私人 DNS + WiFi 探测） =================

fn hhmm_min(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 5
        || b[2] != b':'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 2 || c.is_ascii_digit())
    {
        return None;
    }
    let h: i64 = s[..2].parse().ok()?;
    let m: i64 = s[3..].parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}
fn night_window_at(start: Option<i64>, end: Option<i64>, now_min: i64) -> bool {
    let (Some(s), Some(e)) = (start, end) else {
        return false;
    };
    if s == e {
        return false;
    }
    if s < e {
        now_min >= s && now_min < e
    } else {
        now_min >= s || now_min < e
    }
}
fn in_night_window(cfg: &Cfg) -> bool {
    let (_, _, _, h, m, _) = crate::tz::local_parts(epoch());
    night_window_at(
        hhmm_min(&cfg.get_or("NIGHT_START", "23:00")),
        hhmm_min(&cfg.get_or("NIGHT_END", "07:00")),
        h * 60 + m,
    )
}
fn mode_apply_config(ctx: &Ctx, mode: i32) -> bool {
    let (qm, qf, ie) = match mode {
        0 => ("0", "0", "0"),
        2 => ("2", "1", "1"),
        _ => ("1", "1", "0"),
    };
    let m = mode.to_string();
    cfg_write(
        ctx,
        &[
            ("IPBLK_MODE", &m),
            ("QUIC_MODE", qm),
            ("QUIC_FILTER", qf),
            ("IPBLOCK_ENABLE", ie),
        ],
    )
}
/// night-tick：时段内档位 2→1（记原档位双记 state+config），时段外
/// 恢复；手动改档位 override 当晚优先；状态丢失自愈记账。
fn night_tick(ctx: &Ctx) {
    let cfg = Cfg::load(ctx);
    let state = ctx.data.join("run/.night_ip.state");
    let over = ctx.data.join("run/.night_ip.override");
    let mut saved = cfg.get("NIGHT_SAVED_MODE");
    if saved != "1" && saved != "2" {
        saved = read_lossy(&state).trim().to_string();
        if saved != "1" && saved != "2" {
            saved = String::new();
        }
    }
    let night_off = cfg.get_or("NIGHT_IP_OFF", "0") != "1";
    if night_off || !in_night_window(&cfg) {
        let _ = std::fs::remove_file(&over);
        if saved == "2" && cfg.ipblk_mode() == 1 {
            if mode_apply_config(ctx, 2) {
                mode_converge(ctx, 2);
                let _ = std::fs::remove_file(&state);
                cfg_write(ctx, &[("NIGHT_SAVED_MODE", "")]);
                append_daemon_log(
                    ctx,
                    &format!("{} night-tick: 夜间结束，恢复档位 2", now_stamp()),
                );
            }
            return;
        }
        let _ = std::fs::remove_file(&state);
        if night_off || saved == "2" {
            if !saved.is_empty() {
                cfg_write(ctx, &[("NIGHT_SAVED_MODE", "")]);
            }
        } else if saved.is_empty() && cfg.ipblk_mode() == 1 {
            cfg_write(ctx, &[("NIGHT_SAVED_MODE", "1")]);
        }
        return;
    }
    if over.exists() {
        return;
    }
    let mode = cfg.ipblk_mode();
    if mode == 2 && cfg.enabled() {
        let _ = write_text(&state, "2\n");
        cfg_write(ctx, &[("NIGHT_SAVED_MODE", "2")]);
        if mode_apply_config(ctx, 1) {
            mode_converge(ctx, 1);
            append_daemon_log(
                ctx,
                &format!("{} night-tick: 夜间时段，IP 层关（档位 2->1）", now_stamp()),
            );
        }
    } else if mode == 1 && saved.is_empty() && cfg.enabled() {
        let _ = write_text(&state, "2\n");
        cfg_write(ctx, &[("NIGHT_SAVED_MODE", "2")]);
        append_daemon_log(
            ctx,
            &format!(
                "{} night-tick: 夜间状态丢失自愈（档位 1 按定时切记账，出时段恢复 2）",
                now_stamp()
            ),
        );
    }
}

fn settings_bin() -> Option<String> {
    crate::util::look_path("settings").map(|p| p.to_string_lossy().into_owned())
}
/// r184: settings 专用管道捕获，绝不走 run_bounded 的 DATA 目录
/// 文件捕获。`settings` 实为 `cmd settings`：shell-command
/// transaction 把调用方 stdin/stdout/stderr 三个 fd 经 binder 传给
/// system_server 由它写结果。stdout 指向模块 DATA 目录文件时
/// (adb_data_file/ksu_file 标签) system_server 无写权限，事务整笔
/// 失败 rc=2 `Failure calling service settings: Failed transaction
/// (2147483646)`，list/get/put 全灭 (vivo 临时 root 诊断 2027:
/// 看护每分钟失败、captive 键从没写进，同期诊断进程管道捕获同
/// 命令可读 wifi.vivo.com.cn)。diag/batch2/ipblk 的 settings 全是
/// 管道捕获所以正常。管道由本进程排空 (双线程并行读防 list
/// global 输出超 64K 管道缓冲死锁)，15s 超时杀进程组 rc=124。
/// 返回 (rc, stdout；stdout 空时退 stderr 供失败定性)。
fn run_settings_pipe(ctx: &Ctx, argv: &[String], timeout_s: i64) -> (i32, String) {
    use std::io::Read as _;
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    if argv.is_empty() {
        return (127, String::new());
    }
    let mut cmd = std::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0);
    for (k, v) in ctx.child_envs(&[]) {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return (127, String::new()),
    };
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut p) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match p.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if buf.len() < 8 * 1024 * 1024 {
                                buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                    }
                }
            }
            buf
        })
    };
    let out_thread = drain(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    );
    let err_thread = drain(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    );
    let pid = child.id() as i32;
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(timeout_s.max(1) as u64);
    let mut timed_out = false;
    let rc = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    kill_group(pid, crate::sys::SIGTERM);
                    let kd = std::time::Instant::now() + std::time::Duration::from_secs(1);
                    let mut done = false;
                    while std::time::Instant::now() < kd {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            done = true;
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    if !done {
                        kill_group(pid, crate::sys::SIGKILL);
                        let _ = child.wait();
                    }
                    break 124;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => break 1,
        }
    };
    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
    if timed_out {
        return (rc, format!("timeout after {timeout_s}s {stderr}"));
    }
    if stdout.is_empty() {
        (rc, stderr)
    } else {
        (rc, stdout)
    }
}
/// settings list global 一次快照解析所需键（旧版每分钟多次 settings
/// get spawn 系统服务）。命令缺失/失败返回 None，调用方不写节流戳。
fn settings_snapshot(ctx: &Ctx) -> Option<HashMap<String, String>> {
    let bin = settings_bin()?;
    let argv = vec![bin.clone(), "list".to_string(), "global".to_string()];
    let (list_rc, out) = run_settings_pipe(ctx, &argv, 15);
    let mut map = HashMap::new();
    if list_rc == 0 {
        for line in out.lines() {
            if let Some(eq) = line.find('=') {
                map.insert(
                    line[..eq].to_string(),
                    line[eq + 1..].trim_end_matches('\r').to_string(),
                );
            }
        }
    }
    if !map.is_empty() {
        return Some(map);
    }
    // r182: vivo 临时 root 上 list global 一直失败/空 (诊断
    // 1954: 无 .wifi_tick.stamp、captive 键从没写进去, 但
    // settings get 逐键可读)。list 失败退逐键 get 只取所需
    // 10 键, 不再整轮放弃; 全失败才 None 并记日志定性。
    let mut keys: Vec<&str> = vec!["private_dns_mode", "private_dns_specifier"];
    keys.extend(WIFI_CAPTIVE_PAIRS.iter().map(|(k, _)| *k));
    // r184: 逐键失败的首个 rc/输出单独记, 旧版日志把 list 的
    // rc/out 冒充逐键结果 (变量遮蔽), 误导定性。
    let mut get_fail = String::new();
    for key in keys {
        let argv = vec![
            bin.clone(),
            "get".to_string(),
            "global".to_string(),
            key.to_string(),
        ];
        let (rc, out) = run_settings_pipe(ctx, &argv, 15);
        if rc == 0 {
            map.insert(key.to_string(), out.trim().to_string());
        } else if get_fail.is_empty() {
            get_fail = format!(
                "get {key} rc={rc} out={}",
                out.lines().next().unwrap_or("").trim()
            );
        }
    }
    if map.is_empty() {
        let first = out.lines().next().unwrap_or("").trim();
        append_daemon_log(
            ctx,
            &format!(
                "{} settings snapshot failed: list rc={list_rc} out={first}; per-key get all failed {get_fail} (captive/private-dns fix deferred)",
                now_stamp()
            ),
        );
        return None;
    }
    Some(map)
}
fn settings_put(ctx: &Ctx, key: &str, val: &str) -> bool {
    let Some(bin) = settings_bin() else {
        return false;
    };
    let argv = vec![
        bin,
        "put".to_string(),
        "global".to_string(),
        key.to_string(),
        val.to_string(),
    ];
    let (rc, out) = run_settings_pipe(ctx, &argv, 15);
    if rc != 0 {
        append_daemon_log(
            ctx,
            &format!(
                "{} settings put {key} failed rc={rc} out={}",
                now_stamp(),
                out.lines().next().unwrap_or("").trim()
            ),
        );
    }
    rc == 0
}
fn private_dns_apply(ctx: &Ctx, snap: &HashMap<String, String>) {
    let cfg = Cfg::load(ctx);
    if cfg.get_or("PRIVATE_DNS_AUTO", "1") != "1" || !cfg.enabled() {
        return;
    }
    let mode = snap
        .get("private_dns_mode")
        .cloned()
        .unwrap_or_else(|| "null".into());
    let spec = snap
        .get("private_dns_specifier")
        .cloned()
        .unwrap_or_else(|| "null".into());
    let mut changed = String::new();
    if mode != "opportunistic" && settings_put(ctx, "private_dns_mode", "opportunistic") {
        changed.push_str(&format!("mode:{mode}->opportunistic"));
    }
    if !spec.is_empty() && spec != "null" && settings_put(ctx, "private_dns_specifier", "") {
        changed.push_str(" specifier:cleared");
    }
    if !changed.is_empty() {
        append_daemon_log(ctx, &format!("{} private-dns-auto:{changed}", now_stamp()));
    }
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
fn wifi_captive_apply(ctx: &Ctx, snap: &HashMap<String, String>) {
    let cfg = Cfg::load(ctx);
    if cfg.get_or("WIFI_CAPTIVE_FIX", "1") != "1" || !cfg.enabled() {
        return;
    }
    let mut changed = String::new();
    let mut failed = String::new();
    for (key, val) in WIFI_CAPTIVE_PAIRS {
        if snap.get(key).map(|s| s.as_str()).unwrap_or("") != val {
            if settings_put(ctx, key, val) {
                changed.push_str(&format!(" {key}"));
            } else {
                failed.push_str(&format!(" {key}"));
            }
        }
    }
    if !changed.is_empty() {
        append_daemon_log(
            ctx,
            &format!("{} wifi-captive-fix: set{changed}", now_stamp()),
        );
    }
    if !failed.is_empty() {
        append_daemon_log(
            ctx,
            &format!("{} wifi-captive-fix: put failed{failed}", now_stamp()),
        );
    }
}
/// minute-tick 的 settings 部分：私人 DNS 5 分钟一查、WiFi 键 15
/// 分钟一查，到期才快照一次两边共用；状态没变零写入。
fn minute_settings_tick(ctx: &Ctx) {
    let cfg = Cfg::load(ctx);
    if !cfg.enabled() {
        return;
    }
    let now = epoch();
    if now <= 0 {
        return;
    }
    let due_pd = cfg.get_or("PRIVATE_DNS_AUTO", "1") == "1"
        && now - read_stamp_i64(&ctx.data.join("run/.pdns_tick.stamp")) >= 300;
    let due_wifi = cfg.get_or("WIFI_CAPTIVE_FIX", "1") == "1"
        && now - read_stamp_i64(&ctx.data.join("run/.wifi_tick.stamp")) >= 300; // r168: WiFi 键 15->5 分钟, 系统改回探测键后尽快纠正
    if !due_pd && !due_wifi {
        return;
    }
    let Some(snap) = settings_snapshot(ctx) else {
        return;
    };
    if due_pd {
        private_dns_apply(ctx, &snap);
        let _ = write_text(&ctx.data.join("run/.pdns_tick.stamp"), &format!("{now}\n"));
    }
    if due_wifi {
        wifi_captive_apply(ctx, &snap);
        let _ = write_text(&ctx.data.join("run/.wifi_tick.stamp"), &format!("{now}\n"));
    }
}
fn minute_tick_internal(ctx: &Ctx) {
    night_tick(ctx);
    minute_settings_tick(ctx);
}
pub fn minute_tick_cmd() -> i32 {
    minute_tick_internal(&Ctx::new());
    println!("ok");
    0
}

// ================= 看护循环（service.sh 主体） =================

static WD_STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn on_wd_signal(_sig: i32) {
    WD_STOP.store(true, Ordering::Relaxed);
}

/// 循环尾退避睡：只压 ensure 连败（守护已拉起时保持 5s 死亡检测）。
fn loop_sleep_s(fail: i64, ensure_ok: bool) -> i64 {
    if ensure_ok {
        return 5;
    }
    if fail >= 6 {
        60
    } else if fail >= 4 {
        30
    } else if fail >= 2 {
        15
    } else {
        5
    }
}
fn watchdog_delay_s(count: i64) -> i64 {
    if count >= 6 {
        120
    } else if count >= 3 {
        30
    } else {
        0
    }
}
fn cloud_gap_s(result: &str) -> i64 {
    match result {
        "ok" | "running" | "" => 3600,
        _ => 600,
    }
}
fn lists_gap_s(block: Option<i64>) -> i64 {
    match block {
        Some(n) if n >= 1000 => 120,
        _ => 30,
    }
}
fn counts_healthy(
    block: Option<i64>,
    allow: Option<i64>,
    wb: Option<i64>,
    wa: Option<i64>,
) -> bool {
    matches!(block, Some(n) if n >= 1000)
        && matches!(allow, Some(n) if n >= 20)
        && matches!(wb, Some(n) if n >= 5)
        && matches!(wa, Some(n) if n >= 5)
}
/// uptime 口径缓存龄：缺失/残缺/跨重启（负龄）一律 9999 逼重算。
fn cache_age(ts: i64, now: i64, exists_nonempty: bool) -> i64 {
    if !exists_nonempty || ts <= 0 {
        return 9999;
    }
    let age = now - ts;
    if age < 0 {
        9999
    } else {
        age
    }
}
fn epoch_age(ts: i64, now: i64) -> i64 {
    if ts <= 0 || now <= 0 {
        return 9999;
    }
    let age = now - ts;
    if age < 0 {
        9999
    } else {
        age
    }
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum JobTimeout {
    None,
    Term,
    Kill,
}
fn job_timeout(elapsed: i64, term_at: i64, kill_at: i64, already_termed: bool) -> JobTimeout {
    if elapsed > kill_at {
        JobTimeout::Kill
    } else if elapsed > term_at && !already_termed {
        JobTimeout::Term
    } else {
        JobTimeout::None
    }
}
/// guard 稳态免 spawn 判定：守护在跑、guard=0、DoQ 链在位、且距上次
/// 强制复验 <120s 时跳过（链被外力清掉靠 120s 复验自愈）。
fn guard_skip(alive: bool, state: &str, doq: &str, doq_want: &str, since_force: i64) -> bool {
    alive && since_force < 120 && state == "0" && !doq.is_empty() && doq == doq_want
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum CloudAction {
    Skip,
    SpawnBoot,
    SpawnDirty,
    SpawnEmpty,
    SpawnInterval,
    None,
}
struct CloudInputs {
    enabled: bool,
    cleared: bool,
    lock_holder_alive: bool,
    running_fresh: bool,
    cloud_auto_off: bool,
    cloud_rules_off: bool,
    boot_pending: bool,
    boot_spawn_age: Option<i64>, // None=还没 spawn 过
    boot_done: bool,
    dirty: bool,
    dirty_age_ok: bool,
    rules_n: i64,
    interval_due: Option<bool>, // None=无成功戳
}
fn cloud_decision(i: &CloudInputs) -> CloudAction {
    if !i.enabled || i.cleared || i.lock_holder_alive || i.running_fresh {
        return CloudAction::Skip;
    }
    if i.cloud_auto_off || i.cloud_rules_off {
        return CloudAction::Skip;
    }
    if i.boot_pending && !i.boot_done {
        match i.boot_spawn_age {
            Some(age) if age < 600 => return CloudAction::Skip,
            _ => return CloudAction::SpawnBoot,
        }
    }
    if i.dirty && i.dirty_age_ok {
        return CloudAction::SpawnDirty;
    }
    if i.rules_n < 100 {
        return CloudAction::SpawnEmpty;
    }
    match i.interval_due {
        None => CloudAction::SpawnInterval,
        Some(true) => CloudAction::SpawnInterval,
        Some(false) => CloudAction::None,
    }
}

#[derive(Clone, Copy, Default, PartialEq, Debug)]
struct WarmNeeds {
    core: bool,
    tools: bool,
    slow: bool,
    ipblk: bool,
}
struct WarmInputs {
    core_age: i64,
    core_want: i64,
    tools_age: i64,
    tools_want: i64,
    tools_recent: bool,
    slow_age: i64,
    slow_want: i64,
    ipblk_age: i64,
    ipblk_want: i64,
    jb_force: bool,
    tools_cache_exists: bool,
}
fn warm_needs(i: &WarmInputs) -> WarmNeeds {
    let mut n = WarmNeeds {
        core: i.core_age >= i.core_want,
        tools: if i.tools_recent {
            i.tools_age >= i.tools_want
        } else {
            i.tools_age >= 300
        },
        slow: i.slow_age >= i.slow_want,
        ipblk: i.ipblk_age >= i.ipblk_want,
    };
    if i.jb_force {
        n.core = true;
        n.tools = true;
    }
    // ipblk 预热会清 panel 缓存：同轮必须重建 core（tools 原本存在
    // 也一并重建），不留冷缓存给下一次打开。
    if n.ipblk {
        n.core = true;
        if i.tools_cache_exists {
            n.tools = true;
        }
    }
    n
}

#[derive(Clone, Copy)]
struct Job {
    pid: i32,
    since: i64,
    killed: bool,
}
struct WdState {
    cfg: Cfg,
    fail: i64,
    ensure_ok: bool,
    was_running: bool,
    last_ensure_ok: i64,
    alive_since: i64,
    cooldown_until: i64,
    ensure_job: Option<Job>,
    guard_job: Option<Job>,
    stop_job: Option<Job>,
    warm_job: Option<Job>,
    warm_since: i64,
    last_panel_warm: i64,
    jb_warmed: bool,
    jb_mode: bool,
    last_guard_out: String,
    last_guard_force: i64,
    last_lists: i64,
    lc_block: Option<i64>,
    last_tick: i64,
    last_logs_gate: i64,
    last_cloud_check: i64,
    cloud_result: String,
    cloud_result_at: i64,
    boot_cloud_pending: bool,
    boot_cloud_spawn_ts: i64,
    last_appwarm: i64,
    last_stop_try: i64,
    last_bin_status: i64,
    last_wd: i64,
    last_alive_note: i64,
    orphans: Vec<i32>,
}
impl WdState {
    fn new(now: i64) -> WdState {
        WdState {
            cfg: Cfg::default(),
            fail: 0,
            ensure_ok: true,
            was_running: false,
            last_ensure_ok: 0,
            alive_since: 0,
            cooldown_until: 0,
            ensure_job: None,
            guard_job: None,
            stop_job: None,
            warm_job: None,
            warm_since: -100,
            last_panel_warm: -100,
            jb_warmed: false,
            jb_mode: false,
            last_guard_out: String::new(),
            last_guard_force: 0,
            last_lists: 0,
            lc_block: None,
            last_tick: 0,
            last_logs_gate: 0,
            last_cloud_check: -3600,
            cloud_result: String::new(),
            cloud_result_at: 0,
            boot_cloud_pending: true,
            boot_cloud_spawn_ts: 0,
            // r116 意图：app-labels 全量开机延后 10 分钟、之后 12h 一轮。
            // shell 版此处 epoch/uptime 混算导致永不到期，这里按 uptime
            // 口径修正（tick 比较本就是 uptime）。
            last_appwarm: now - 43200 + 600,
            last_stop_try: 0,
            last_bin_status: 0,
            last_wd: 0,
            last_alive_note: 0,
            orphans: Vec::new(),
        }
    }
    fn track(&mut self, pid: Option<i32>) {
        if let Some(p) = pid {
            if p > 0 {
                self.orphans.push(p);
            }
        }
    }
    fn reap_orphans(&mut self) {
        self.orphans
            .retain(|p| matches!(poll_child(*p), ChildState::Running));
    }
    fn spawn_ensure(&mut self, ctx: &Ctx, now: i64) {
        if self.ensure_job.is_some() {
            return;
        }
        let _ = std::fs::remove_file(ctx.data.join("run/.ensure.out"));
        match fork_task(ctx, ForkTask::Ensure, Some(&ctx.data.join("run/.ensure.out"))) {
            Some(pid) => {
                self.ensure_job = Some(Job {
                    pid,
                    since: now,
                    killed: false,
                });
            }
            None => {
                // fork 失败退 shell ensure（仍异步单飞，不堵循环）
                match spawn_adblock(ctx, &["ensure"], Some(&ctx.data.join("run/.ensure.out"))) {
                    Some(pid) => {
                        self.ensure_job = Some(Job {
                            pid,
                            since: now,
                            killed: false,
                        });
                    }
                    None => {
                        self.fail += 1;
                        self.ensure_ok = false;
                        svc_log(ctx, &format!("ensure spawn failed (fail={})", self.fail));
                    }
                }
            }
        }
    }
    fn reap_ensure(&mut self, ctx: &Ctx, now: i64) {
        let Some(job) = self.ensure_job else { return };
        match poll_child(job.pid) {
            ChildState::Running => match job_timeout(now - job.since, 90, 100, job.killed) {
                JobTimeout::Term => {
                    self.fail += 1;
                    self.ensure_ok = false;
                    self.was_running = false;
                    svc_log(
                        ctx,
                        &format!(
                            "ensure hung >90s (pid={}), killing its process group (fail={})",
                            job.pid, self.fail
                        ),
                    );
                    kill_group(job.pid, crate::sys::SIGTERM);
                    if let Some(j) = &mut self.ensure_job {
                        j.killed = true;
                    }
                }
                JobTimeout::Kill => kill_group(job.pid, crate::sys::SIGKILL),
                JobTimeout::None => {}
            },
            ChildState::Exited(rc) => {
                self.ensure_job = None;
                if job.killed {
                    return;
                }
                if rc == 0 {
                    self.ensure_ok = true;
                    self.last_ensure_ok = now;
                    self.was_running = true;
                } else {
                    self.ensure_ok = false;
                    self.was_running = false;
                    self.fail += 1;
                    let out = read_lossy(&ctx.data.join("run/.ensure.out"));
                    let first = out.lines().next().unwrap_or("").trim().to_string();
                    svc_log(
                        ctx,
                        &format!("ensure failed rc={rc} (fail={}) {first}", self.fail),
                    );
                }
            }
            ChildState::Gone => {
                // 子进程已被回收/不是子进程：结果未知，按失败记账不假成功
                self.ensure_job = None;
                if !job.killed {
                    self.ensure_ok = false;
                    self.was_running = false;
                    self.fail += 1;
                    svc_log(
                        ctx,
                        &format!("ensure result unknown (child gone, fail={})", self.fail),
                    );
                }
            }
        }
    }
    fn reap_guard(&mut self, ctx: &Ctx, now: i64) {
        let Some(job) = self.guard_job else { return };
        match poll_child(job.pid) {
            ChildState::Running => match job_timeout(now - job.since, 30, 40, job.killed) {
                JobTimeout::Term => {
                    svc_log(
                        ctx,
                        &format!(
                            "iprev-guard hung >30s (pid={}), killing its process group",
                            job.pid
                        ),
                    );
                    kill_group(job.pid, crate::sys::SIGTERM);
                    if let Some(j) = &mut self.guard_job {
                        j.killed = true;
                    }
                }
                JobTimeout::Kill => kill_group(job.pid, crate::sys::SIGKILL),
                JobTimeout::None => {}
            },
            _ => {
                self.guard_job = None;
                let out = read_lossy(&ctx.data.join("run/.guard_poll.out"))
                    .trim_end()
                    .to_string();
                // 输出只在内容变化时记日志（节流，不每 5 秒灌一行）
                if !out.is_empty() && out != self.last_guard_out {
                    self.last_guard_out = out.clone();
                    svc_log(ctx, &format!("iprev-guard: {out}"));
                }
            }
        }
    }
    fn reap_stop(&mut self, ctx: &Ctx, now: i64) {
        let Some(job) = self.stop_job else { return };
        match poll_child(job.pid) {
            ChildState::Running => {
                if now - job.since > 60 {
                    svc_log(
                        ctx,
                        &format!(
                            "stop hung >60s (pid={}), killing its process group",
                            job.pid
                        ),
                    );
                    kill_group(job.pid, crate::sys::SIGTERM);
                    if now - job.since > 70 {
                        kill_group(job.pid, crate::sys::SIGKILL);
                    }
                }
            }
            _ => self.stop_job = None,
        }
    }
    fn reap_warm(&mut self, ctx: &Ctx, now: i64) {
        let Some(job) = self.warm_job else { return };
        match poll_child(job.pid) {
            ChildState::Running => {
                if now - job.since > 120 {
                    svc_log(
                        ctx,
                        &format!(
                            "panel warm hung >120s (pid={}), killing its process group",
                            job.pid
                        ),
                    );
                    kill_group(job.pid, crate::sys::SIGTERM);
                    if now - job.since > 130 {
                        kill_group(job.pid, crate::sys::SIGKILL);
                    }
                }
            }
            _ => self.warm_job = None,
        }
    }
    /// quic_guard 5s 轮调（iprev-guard 回调，异步单飞）：守护刚死时
    /// 443 回落 ≤5s；稳态免 spawn（见 guard_skip）。
    fn guard_poll(&mut self, ctx: &Ctx) {
        let now = uptime();
        self.reap_guard(ctx, now);
        if !self.cfg.enabled() {
            return;
        }
        let state_path = ctx.data.join("run/ipblk.quicguard");
        if state_path.is_file() {
            let kv = kv_file(&state_path);
            let skip = guard_skip(
                daemon_alive_light(ctx),
                kv.get("guard").map(|s| s.as_str()).unwrap_or(""),
                kv.get("doq").map(|s| s.as_str()).unwrap_or(""),
                kv.get("doq_want").map(|s| s.as_str()).unwrap_or(""),
                now - self.last_guard_force,
            );
            if skip {
                return;
            }
        }
        if self.guard_job.is_some() {
            return;
        }
        // r176: IP灌装进行中 guard 让路, 不 spawn 抢 xtables 锁
        // (诊断1713 guard hung>30s 被杀又立刻再起)。
        {
            let owner = read_lossy(&ctx.data.join("run/ipblk.sync.lock/owner"));
            let spid: i32 = owner.split('-').next().and_then(|x| x.trim().parse().ok()).unwrap_or(0);
            if spid > 0 && pid_alive(spid as i64) {
                return;
            }
        }
        self.last_guard_force = now;
        let _ = std::fs::remove_file(ctx.data.join("run/.guard_poll.out"));
        match spawn_self(
            ctx,
            &["iprev-guard"],
            Some(&ctx.data.join("run/.guard_poll.out")),
        ) {
            Some(pid) => {
                self.guard_job = Some(Job {
                    pid,
                    since: now,
                    killed: false,
                });
            }
            None => svc_log(ctx, "iprev-guard spawn failed"),
        }
    }
    fn panel_warm(&mut self, ctx: &Ctx, now: i64) {
        self.reap_warm(ctx, now);
        let mut warm_gap = 20i64;
        let mut core_want = 40i64;
        let mut tools_want = 40i64;
        let mut warm_backoff = 45i64;
        let mut slow_want = 25i64;
        let mut ipblk_want = 50i64;
        // r154: 面板 10 分钟没打开就降预热频（永久 root 同样适用，
        // 旧版只有越狱模式降频，永久 root 每 ~45s 预热一轮抢 CPU）
        {
            let po = read_stamp_i64(&ctx.data.join("run/.panel_open"));
            if !(po > 0 && (0..600).contains(&(now - po))) {
                // r201: 面板关 >10min 预热全降 600s (闲置 spawn/
                // iptables 抢锁大头; 首开现读现算, slow 最旧 10min)。
                core_want = 600;
                tools_want = 600;
                warm_backoff = 300;
                slow_want = 600;
                ipblk_want = 600;
            }
        }
        if self.jb_mode {
            let po = read_stamp_i64(&ctx.data.join("run/.panel_open"));
            if po > 0 && (0..600).contains(&(now - po)) {
                warm_gap = 15;
                core_want = 25;
                tools_want = 25;
                warm_backoff = 30;
                slow_want = 40;
                ipblk_want = 90;
            } else {
                core_want = 600;
                tools_want = 600;
                slow_want = 600;
                ipblk_want = 600;
            }
        }
        if now - self.last_panel_warm < warm_gap {
            return;
        }
        self.last_panel_warm = now;
        // 越狱模式 service 起来先预热 core+tools 一次（软重启首开命中）
        let mut jb_force = false;
        if !self.jb_warmed {
            let state = kv_file(&ctx.data.join("run/root_mode.state"));
            if !state.is_empty() {
                let boot_id = read_lossy(Path::new("/proc/sys/kernel/random/boot_id"))
                    .trim()
                    .to_string();
                let cached_boot = state.get("boot_id").cloned().unwrap_or_default();
                if !boot_id.is_empty() && cached_boot != boot_id {
                    // 上次开机旧缓存，不锁死，等 status 刷新后下轮再判
                } else if state.get("root_mode").map(|s| s.as_str()) == Some("jailbreak") {
                    self.jb_warmed = true;
                    jb_force = true;
                    self.jb_mode = true;
                } else {
                    self.jb_warmed = true;
                }
            }
        }
        let core_cache = ctx.data.join("run/.panel_core.cache");
        let tools_cache = ctx.data.join("run/.panel_tools.cache");
        let core_age = cache_age(
            read_stamp_i64(&ctx.data.join("run/.panel_core.cache.ts")),
            now,
            file_size(&core_cache) > 0,
        );
        let tools_age = cache_age(
            read_stamp_i64(&ctx.data.join("run/.panel_tools.cache.ts")),
            now,
            file_size(&tools_cache) > 0,
        );
        let pto = read_stamp_i64(&ctx.data.join("run/.panel_tools_open"));
        let tools_recent = pto > 0 && (0..1800).contains(&(now - pto));
        let slow_age = epoch_age(
            parse_i64(
                kv_file(&ctx.data.join("run/.status_slow.env"))
                    .get("at")
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            ),
            epoch(),
        );
        // vc302: cache 文件缺失/为空时年龄恒 9999。旧版只看 .ts：
        // cache 被 cfg_set/写命令清掉但 .ts 还在时判「新鲜」，
        // 预热永不补刷，status 恒回冷缓存骨架「状态刷新中」。
        // core/tools 早已用 cache_age 带存在性，ipblk 漏了。
        let ipblk_age = cache_age(
            read_stamp_i64(&ctx.data.join("run/.ipblk_status.cache.ts")),
            epoch(),
            file_size(&ctx.data.join("run/.ipblk_status.cache")) > 0,
        );
        let needs = warm_needs(&WarmInputs {
            core_age,
            core_want,
            tools_age,
            tools_want,
            tools_recent,
            slow_age,
            slow_want,
            ipblk_age,
            ipblk_want,
            jb_force,
            tools_cache_exists: file_size(&tools_cache) > 0,
        });
        if !needs.core && !needs.tools && !needs.slow && !needs.ipblk {
            return;
        }
        if self.warm_job.is_some() {
            return;
        }
        if now - self.warm_since < warm_backoff {
            return;
        }
        // 预热直走 panel.sh->Rust（慢数据同走 Rust 入口）；ipblk 预热
        // 排在 panel-data 之前（它会清 panel 缓存，缓存最后落盘）。
        let script = "[ \"$2\" = \"1\" ] && \"$8\" panel-slow-refresh >/dev/null 2>&1; [ \"$3\" = \"1\" ] && \"$1\" ipblk-status-refresh >/dev/null 2>&1; if [ \"$4\" = \"1\" ]; then rm -f \"$6\" 2>/dev/null; \"$8\" panel-data core >/dev/null 2>&1; fi; if [ \"$5\" = \"1\" ]; then rm -f \"$7\" 2>/dev/null; \"$8\" panel-data tools >/dev/null 2>&1; fi";
        let b = |v: bool| if v { "1".to_string() } else { "0".to_string() };
        let mut argv: Vec<String> = Vec::new();
        if crate::util::look_path("nice").is_some() {
            argv.extend(["nice".into(), "-n".into(), "10".into()]);
        }
        argv.extend([
            "sh".into(),
            "-c".into(),
            script.into(),
            "_".into(),
            self_argv(ctx, &[])[0].clone(),
            b(needs.slow),
            b(needs.ipblk),
            b(needs.core),
            b(needs.tools),
            ctx.data
                .join("run/.panel_core.cache.ts")
                .to_string_lossy()
                .into_owned(),
            ctx.data
                .join("run/.panel_tools.cache.ts")
                .to_string_lossy()
                .into_owned(),
            ctx.moddir.join("nora-adblockd").to_string_lossy().into_owned(),
        ]);
        match spawn_detached(ctx, &argv, None, &[]) {
            Some(pid) => {
                self.warm_job = Some(Job {
                    pid,
                    since: now,
                    killed: false,
                });
                self.warm_since = now;
            }
            None => svc_log(ctx, "panel warm spawn failed"),
        }
    }
    /// cloud 自动更新调度判定（下载编排回调 adblock update-rules）：
    /// 开机先比指纹、dirty 立即补拉、名单空占位补拉、到期按间隔拉；
    /// 锁活着/running 未超时/关开关/clear-cloud 一律不拉。
    fn cloud_check(&mut self, ctx: &Ctx) {
        let now_e = epoch();
        let lockdir = ctx.data.join("run/.cloud_update.lock");
        let holder_alive = if lockdir.is_dir() {
            let pid = first_field_i64(&read_lossy(&lockdir.join("holder")));
            pid > 0 && pid_alive(pid)
        } else {
            false
        };
        let status_kv = kv_file(&ctx.data.join("run/cloud_status.txt"));
        let running_fresh = status_kv.get("status").map(|s| s.as_str()) == Some("running") && {
            let ts = parse_i64(
                status_kv
                    .get("running_ts")
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            );
            now_e > 0 && ts > 0 && now_e - ts < 900
        };
        let boot_done = self.boot_cloud_spawn_ts > 0
            && status_kv.get("result").map(|s| s.as_str()) == Some("ok")
            && parse_i64(
                status_kv
                    .get("last_update_ts")
                    .map(|s| s.as_str())
                    .unwrap_or(""),
            ) >= self.boot_cloud_spawn_ts;
        if boot_done && self.boot_cloud_pending {
            self.boot_cloud_pending = false;
            svc_log(
                ctx,
                "boot cloud check done (fingerprint compared, up to date or updated)",
            );
        }
        let dirty = kv_file(&ctx.data.join("run/rules_sync.state"))
            .get("dirty")
            .map(|s| s.as_str())
            == Some("1");
        let last_update = parse_i64(
            status_kv
                .get("last_update_ts")
                .map(|s| s.as_str())
                .unwrap_or(""),
        );
        let dirty_age_ok = now_e == 0 || now_e - last_update >= 900;
        let counts = kv_file(&ctx.data.join("run/counts.env"));
        let rules_n = match counts
            .get("block")
            .and_then(|v| v.trim().parse::<i64>().ok())
        {
            Some(n) => n,
            None => {
                if file_size(&ctx.listdir.join("blocklist.txt")) >= 20000 {
                    1000
                } else {
                    0
                }
            }
        };
        let interval: i64 = self
            .cfg
            .get("CLOUD_INTERVAL_HOURS")
            .trim()
            .parse()
            .unwrap_or(12);
        let mut last_ts = parse_i64(
            status_kv
                .get("last_success_ts")
                .map(|s| s.as_str())
                .unwrap_or(""),
        );
        if last_ts <= 0 {
            last_ts = last_update;
        }
        let interval_due = if last_ts <= 0 {
            None
        } else {
            Some(now_e - last_ts >= interval * 3600)
        };
        // r215: 首开窗口内不跑 boot cloud check (名单非空时)。
        // 诊断1550 15:49:10 云更新下载 3.4MB + 15:49:24 lists
        // reload 正撞首开抖音搜索; 延到窗口后指纹照比不丢。
        if self.boot_cloud_pending && self.boot_cloud_spawn_ts == 0 && rules_n >= 100 {
            let until = parse_i64(&read_lossy(&ctx.data.join("run/.first_open_until")));
            if until > now_e {
                return;
            }
        }
        let action = cloud_decision(&CloudInputs {
            enabled: self.cfg.enabled(),
            cleared: ctx.data.join("run/.cloud_cleared").exists(),
            lock_holder_alive: holder_alive,
            running_fresh,
            cloud_auto_off: self.cfg.get("CLOUD_AUTO") == "0",
            cloud_rules_off: self.cfg.get("CLOUD_RULES") == "0",
            boot_pending: self.boot_cloud_pending,
            boot_spawn_age: if self.boot_cloud_spawn_ts > 0 {
                Some(now_e - self.boot_cloud_spawn_ts)
            } else {
                None
            },
            boot_done,
            dirty,
            dirty_age_ok,
            rules_n,
            interval_due,
        });
        match action {
            CloudAction::SpawnBoot => {
                self.boot_cloud_spawn_ts = now_e;
                svc_log(ctx, "boot cloud check: comparing local vs cloud rules");
                let pid = spawn_adblock(ctx, &["update-rules"], None);
                if pid.is_none() {
                    svc_log(
                        ctx,
                        "boot cloud check: update-rules spawn failed, retry in 10m",
                    );
                }
                self.track(pid);
            }
            CloudAction::SpawnDirty | CloudAction::SpawnEmpty | CloudAction::SpawnInterval => {
                let pid = spawn_adblock(ctx, &["update-rules"], None);
                if pid.is_none() {
                    svc_log(ctx, "cloud auto update: update-rules spawn failed");
                }
                self.track(pid);
            }
            CloudAction::Skip | CloudAction::None => {}
        }
    }
    fn sleep_slices(&mut self, ctx: &Ctx, secs: i64, guard_during: bool) {
        let mut left = secs;
        while left > 0 && !WD_STOP.load(Ordering::Relaxed) {
            let slice = left.min(5);
            // r200: 整片睡 (旧版 100ms 内层轮询); WD_STOP
            // 响应延迟至多一片 5s, reap/guard 节奏不变。
            std::thread::sleep(std::time::Duration::from_secs(slice as u64));
            left -= slice;
            self.reap_orphans();
            if guard_during && left > 0 {
                self.guard_poll(ctx);
            }
        }
    }
    /// 崩溃循环熔断冷却 600s：链还在、queue-bypass fail-open，guard
    /// 照常轮调；改配置/换名单、关开关、进维护提前结束。
    fn cooldown(&mut self, ctx: &Ctx) {
        let start_e = epoch();
        self.cooldown_until = uptime() + 600;
        svc_log(
            ctx,
            &format!(
                "crash-loop breaker: fail={}, cooling down 600s before next ensure (chains stay, queue-bypass fail-open)",
                self.fail
            ),
        );
        while uptime() < self.cooldown_until && !WD_STOP.load(Ordering::Relaxed) {
            self.sleep_slices(ctx, 5, false);
            self.cfg = Cfg::load(ctx);
            if !self.cfg.enabled() || maintain_active(ctx) {
                break;
            }
            let mut early = false;
            for f in [ctx.data.join("config"), ctx.listdir.join("blocklist.txt")] {
                if mtime_epoch(&f) > start_e && start_e > 0 {
                    svc_log(
                        ctx,
                        &format!(
                            "crash-loop breaker: {} changed, ending cooldown early",
                            f.display()
                        ),
                    );
                    early = true;
                    break;
                }
            }
            if early {
                self.cooldown_until = 0;
                return;
            }
            self.guard_poll(ctx);
            let now = uptime();
            self.reap_ensure(ctx, now);
            self.panel_warm(ctx, now);
        }
        self.cooldown_until = 0;
        svc_log(ctx, "crash-loop breaker: cooldown over, half-open retry");
    }
}

// ---- 看护开机序幕（service.sh 前段等价） ----

fn capture_ksu_runtime(ctx: &Ctx) {
    let mut mode = std::env::var("KSU_RUNTIME_MODE").unwrap_or_default();
    if std::env::var("KSU_LATE_LOAD").as_deref() == Ok("1") {
        mode = "late-load".to_string();
    }
    if matches!(mode.as_str(), "built-in" | "lkm" | "late-load") {
        let boot_id = read_lossy(Path::new("/proc/sys/kernel/random/boot_id"))
            .trim()
            .to_string();
        if !boot_id.is_empty() {
            let _ = std::fs::create_dir_all(&ctx.data);
            let _ = write_text(
                &ctx.data.join("run/.ksu_runtime"),
                &format!("boot_id={boot_id}\nmode={mode}\n"),
            );
        }
    }
}
fn service_lock_owner_alive(ctx: &Ctx, lock: &Path) -> bool {
    let owner = read_lossy(&lock.join("owner"));
    let pid = first_field_i64(&owner);
    if pid <= 0 {
        return false;
    }
    if pid == std::process::id() as i64 {
        return true;
    }
    if !pid_alive(pid) {
        return false;
    }
    let cmd = cmdline_joined(pid);
    let moddir_s = ctx.moddir.to_string_lossy().into_owned();
    cmd.contains(&format!("{moddir_s}/service.sh"))
        || cmd.contains("/nora_adblock/service.sh")
        || cmd.contains("/nora_adblock_temproot/service.sh")
        || (cmd.contains("nora-adblockd")
            && (cmd.contains(" watchdog") || cmd.contains(" service")))
}
/// 看护单例锁：后到者发现活锁直接退出（返回 None）；死锁才清掉重抢，
/// owner 缺失给 3 秒写窗口防双看护。退出时只删自己持有的锁（Drop）。
fn service_lock_acquire(ctx: &Ctx) -> Option<OwnedDirLock> {
    let lock = ctx.data.join("run/.service.lock");
    let content = format!("{} {}\n", std::process::id(), epoch());
    let mut tries = 0;
    loop {
        if let Some(l) = try_mkdir_lock(&lock, "owner", &content) {
            return Some(l);
        }
        if service_lock_owner_alive(ctx, &lock) {
            return None;
        }
        let owner = read_lossy(&lock.join("owner"));
        let pid = first_field_i64(&owner);
        if pid <= 0 {
            let mt = mtime_epoch(&lock);
            let now = epoch();
            if mt > 0 && now > 0 && now - mt < 3 {
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
        }
        let _ = std::fs::remove_dir_all(&lock);
        std::thread::sleep(std::time::Duration::from_secs(1));
        tries += 1;
        if tries >= 3 {
            return None;
        }
    }
}
fn startup_cleanup(ctx: &Ctx) {
    // 数据目录不留备份/旧影子缓存
    if let Ok(rd) = std::fs::read_dir(&ctx.data) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.ends_with(".bak")
                || (name.contains(".guard.bak.")
                    && name
                        .rsplit('.')
                        .next()
                        .map(|s| s.chars().all(|c| c.is_ascii_digit()))
                        .unwrap_or(false))
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let _ = std::fs::remove_file(ctx.data.join("run/ipblk.ebpf.state"));
    for name in [
        ".panel_core.last",
        ".panel_core.last.ts",
        ".panel_tools.last",
        ".panel_tools.last.ts",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, name));
    }
    // modules_update 毒目录（无 module.prop 的残留会被管理器换空壳）
    let moddir_s = ctx.moddir.to_string_lossy().into_owned();
    if moddir_s.contains("/modules/") && !moddir_s.contains("/modules_update/") {
        let upd = PathBuf::from(moddir_s.replacen("/modules/", "/modules_update/", 1));
        // r129: 年龄门——安装窗口内 staging 目录刚建、module.prop
        // 可能还没解出来，此时看护重启跑到这里会把正在安装的
        // staging 整目录删掉。只删 mtime 超 10 分钟的真残留。
        let upd_mt = mtime_epoch(&upd);
        if upd.is_dir()
            && !upd.join("module.prop").exists()
            && upd_mt > 0
            && epoch() - upd_mt > 600
        {
            let _ = std::fs::remove_dir_all(&upd);
        }
    }
    // 自愈已去掉：清旧备份/恢复脚本残留与盯梢进程
    let _ = std::fs::remove_dir_all("/data/adb/.nora_adblock_restore");
    let _ = std::fs::remove_file("/data/adb/post-fs-data.d/nora-adblock-restore.sh");
    let _ = std::fs::remove_file("/data/adb/service.d/nora-adblock-restore-service.sh");
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let pid: i64 = name.parse().unwrap_or(0);
            if pid > 0
                && pid != std::process::id() as i64
                && cmdline_joined(pid).contains(".nora_adblock_restore/watch.sh")
            {
                unsafe { crate::sys::kill(pid as i32, crate::sys::SIGTERM) };
            }
        }
    }
    // 残留临时文件：只清 mtime>10 分钟的，活 pid 后缀不动，时钟未
    // 就绪跳过防误删
    let now = epoch();
    if now > 1_700_000_000 {
        let mut removed = 0;
        if let Ok(rd) = std::fs::read_dir(&ctx.data) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if !(name.starts_with(".sources_view.") || name.starts_with(".diag.") || name.starts_with(".netprobe.") || name.starts_with(".guard_poll") || name.starts_with(".wd_capture.")) {
                    continue;
                }
                if let Some(sfx) = name.rsplit('.').next() {
                    if !sfx.is_empty() && sfx.chars().all(|c| c.is_ascii_digit()) {
                        let pid: i64 = sfx.parse().unwrap_or(0);
                        if pid > 0 && pid_alive(pid) {
                            continue;
                        }
                    }
                }
                let mt = mtime_epoch(&e.path());
                if mt > 0 && now - mt > 600 {
                    let p = e.path();
                    let ok = if p.is_dir() {
                        std::fs::remove_dir_all(&p).is_ok()
                    } else {
                        std::fs::remove_file(&p).is_ok()
                    };
                    if ok {
                        removed += 1;
                    }
                }
            }
        }
        if removed > 0 {
            svc_log(
                ctx,
                &format!("startup cleanup: removed {removed} stale temp file(s) (.sources_view.*/.diag.* older than 10m)"),
            );
        }
    }
}
fn first_start_install(ctx: &Ctx) {
    // customize.sh 极简后安装逻辑挪到首次启动补：.installed-vc 与
    // versionCode 不一致才跑 customize-impl.sh，成功落标记，失败
    // 下次开机重试。staging（modules_update）不跑。
    if ctx.moddir.to_string_lossy().contains("/modules_update/") {
        return;
    }
    let (_, vc) = module_prop(ctx);
    let installed = read_lossy(&ctx.data.join("run/.installed-vc"))
        .trim()
        .to_string();
    // r148: 安装本体直接跑 Rust install，不再经 customize-impl.sh
    let bin_missing = !ctx.moddir.join("nora-adblockd").is_file();
    if vc.is_empty() || (installed == vc && !bin_missing) {
        return;
    }
    svc_log(
        ctx,
        &format!(
            "first-start install vc={vc} (installed={})",
            if installed.is_empty() {
                "none".to_string()
            } else {
                installed
            }
        ),
    );
    let exe = crate::util::self_exe_string(&(ctx.moddir.join("bin/nora-adblockd-arm64")));
    let argv = vec![exe, "install".to_string(), "--modpath".to_string(), ctx.moddir.to_string_lossy().into_owned()];
    let extra = vec![
        (
            "MODPATH".to_string(),
            ctx.moddir.to_string_lossy().into_owned(),
        ),
        ("TMPDIR".to_string(), "/data/local/tmp".to_string()),
        ("BOOTMODE".to_string(), "true".to_string()),
    ];
    let (rc, _, timed_out) = run_bounded(
        ctx,
        &argv,
        300,
        false,
        Some(&ctx.data.join("log/install.log")),
        &extra,
    );
    if rc == 0 {
        let _ = write_text(&ctx.data.join("run/.installed-vc"), &format!("{vc}\n"));
        svc_log(ctx, &format!("first-start install done vc={vc}"));
    } else {
        svc_log(
            ctx,
            &format!(
                "first-start install FAILED rc={rc}{}, retry next boot (see install.log)",
                if timed_out { " (timeout, killed)" } else { "" }
            ),
        );
    }
}
fn sysctl_buffers(ctx: &Ctx) {
    // nfqueue 收包缓冲：抬内核 rmem/wmem 上限，原值每键只记第一次到
    // sysctl.orig 供 uninstall 还原；只读内核写失败不影响看护。
    let pairs: [(&str, &str); 5] = [
        ("net.core.rmem_max", "8388608"),
        ("net.core.rmem_default", "1048576"),
        ("net.core.wmem_max", "8388608"),
        ("net.core.wmem_default", "1048576"),
        ("net.core.netdev_max_backlog", "5000"),
    ];
    let orig_path = ctx.data.join("run/sysctl.orig");
    let orig_text = read_lossy(&orig_path);
    for (key, val) in pairs {
        let path = PathBuf::from(format!("/proc/sys/{}", key.replace('.', "/")));
        if path.exists() && !orig_text.lines().any(|l| l.starts_with(&format!("{key}="))) {
            let orig = read_lossy(&path).trim().to_string();
            if !orig.is_empty() && orig.chars().all(|c| c.is_ascii_digit()) {
                append_text(&orig_path, &format!("{key}={orig}\n"));
            }
        }
        let _ = write_text(&path, &format!("{val}\n"));
    }
    let rmem = read_lossy(Path::new("/proc/sys/net/core/rmem_max"))
        .trim()
        .to_string();
    let backlog = read_lossy(Path::new("/proc/sys/net/core/netdev_max_backlog"))
        .trim()
        .to_string();
    svc_log(
        ctx,
        &format!("nfqueue buffers rmem_max={rmem} backlog={backlog}"),
    );
}
fn getprop(ctx: &Ctx, key: &str) -> String {
    let Some(bin) = crate::util::look_path("getprop") else {
        return String::new();
    };
    let argv = vec![bin.to_string_lossy().into_owned(), key.to_string()];
    let (rc, out, _) = run_bounded(ctx, &argv, 5, true, None, &[]);
    if rc == 0 {
        out.trim().to_string()
    } else {
        String::new()
    }
}

pub fn watchdog_cmd(args: &[String]) -> i32 {
    // 参数：[--moddir <dir>] [--data <dir>] [--listdir <dir>] [MODDIR]
    let mut moddir_arg: Option<PathBuf> = None;
    let mut data_arg: Option<PathBuf> = None;
    let mut listdir_arg: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--moddir" if i + 1 < args.len() => {
                moddir_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--data" if i + 1 < args.len() => {
                data_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--listdir" if i + 1 < args.len() => {
                listdir_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            a if !a.starts_with('-') && moddir_arg.is_none() => {
                moddir_arg = Some(PathBuf::from(a));
                i += 1;
            }
            other => {
                eprintln!("error: watchdog: bad argument: {other}");
                return 2;
            }
        }
    }
    let mut ctx = match moddir_arg {
        Some(m) => Ctx::with_moddir(m),
        None => Ctx::new(),
    };
    if let Some(d) = data_arg {
        ctx.data = d;
    }
    if let Some(l) = listdir_arg {
        ctx.listdir = l;
    }
    // fd 隔离：入口已 --detach；这里再关 pipe/socket 继承 fd 兜底，
    // 长驻进程绝不占管理器/安装管道。
    crate::detach::close_inherited_fds();
    // remove 标志在时只退出不拉守护，等管理器处理卸载
    if !ctx.moddir.to_string_lossy().contains("/modules_update/")
        && (ctx.moddir.join("remove").exists()
            || Path::new("/data/adb/modules/nora_adblock/remove").exists())
    {
        return 0;
    }
    let _ = std::fs::create_dir_all(&ctx.data);
    capture_ksu_runtime(&ctx);
    // 开机生成 root_mode.state（官方信号在 env 里，同步有界跑一次）
    if ctx.adblock_sh().is_file() {
        let extra = vec![
            (
                "KSU_RUNTIME_MODE".to_string(),
                std::env::var("KSU_RUNTIME_MODE").unwrap_or_default(),
            ),
            (
                "KSU_LATE_LOAD".to_string(),
                std::env::var("KSU_LATE_LOAD").unwrap_or_default(),
            ),
        ];
        let (rc, _, timed_out) = run_bounded(
            &ctx,
            &adblock_argv(&ctx, &["root-mode"]),
            30,
            false,
            None,
            &extra,
        );
        if rc != 0 {
            svc_log(
                &ctx,
                &format!(
                    "root-mode rc={rc}{} (root_mode.state may be stale)",
                    if timed_out { " (timeout)" } else { "" }
                ),
            );
        }
    }
    startup_cleanup(&ctx);
    // r181: 全机看护接管。软重启不清旧代看护/守护, 旧代码
    // 继续无门控 spawn iptables 是 r173-r180 屡修不好的主因;
    // 先抢全机 flock (已有新看护则退出), 再杀旧代进程。
    let _wd_guard = match crate::ipt::watchdog_takeover() {
        crate::ipt::WatchdogTakeover::Acquired(g) => g,
        crate::ipt::WatchdogTakeover::HeldByNew => return 0,
    };
    let Some(_svc_lock) = service_lock_acquire(&ctx) else {
        return 0; // 已有活看护，后到者退出
    };
    unsafe {
        crate::sys::signal(crate::sys::SIGTERM, on_wd_signal as usize);
        crate::sys::signal(crate::sys::SIGINT, on_wd_signal as usize);
    }
    first_start_install(&ctx);
    // r215 诊断1550: 首开窗口戳。Box 核心自启慢于守护约 50s,
    // 期间云更新 lists reload/IP 灌装/同步与首开抖音抢锁 churn。
    // 云 boot check 与 IP 灌装延到戳后 (180s), DNS/SNI/QUIC
    // 判定开机即在; 名单为空时云更新不延 (cloud_check 内判)。
    let _ = write_text(&ctx.data.join("run/.first_open_until"), &format!("{}\n", epoch() + 180));
    sysctl_buffers(&ctx);
    ensure_bin_exec(&ctx);
    // 退避计数跨重启清零：上次崩溃循环不让这次开机守护晚起
    let _ = write_text(&ctx.data.join("run/.watchdog_backoff"), "0\n");
    let mut st = WdState::new(uptime());
    st.cfg = Cfg::load(&ctx);
    if st.cfg.enabled() {
        let now = uptime();
        st.spawn_ensure(&ctx, now);
    }
    // 等 boot_completed 有界：uptime>180（软重启/手动启动）不等；
    // 等待期间 reap ensure，守护没起来且距上次 spawn>=15s 再拉。
    if uptime() <= 180 {
        let mut waited = 0;
        while getprop(&ctx, "sys.boot_completed") != "1" {
            if waited >= 90 || WD_STOP.load(Ordering::Relaxed) {
                break;
            }
            st.sleep_slices(&ctx, 2, false);
            waited += 2;
            let now = uptime();
            st.cfg = Cfg::load(&ctx);
            st.reap_ensure(&ctx, now);
            let since_spawn = st.ensure_job.map(|j| now - j.since).unwrap_or(i64::MAX);
            if st.cfg.enabled()
                && st.ensure_job.is_none()
                && since_spawn >= 15
                && !daemon_alive_light(&ctx)
            {
                st.spawn_ensure(&ctx, now);
            }
        }
        st.sleep_slices(&ctx, 2, false);
    }
    // cloud 锁只删 holder 已死的，绝不按年龄强删活锁
    let clock = ctx.data.join("run/.cloud_update.lock");
    if clock.is_dir() {
        let holder = read_lossy(&clock.join("holder"));
        let pid = first_field_i64(&holder);
        if pid > 0 && !pid_alive(pid) {
            let _ = std::fs::remove_dir_all(&clock);
            svc_log(
                &ctx,
                &format!("cleared stale cloud lock (holder={pid} dead)"),
            );
        }
    }
    st.cfg = Cfg::load(&ctx);
    if st.cfg.enabled() {
        let pid = spawn_self(&ctx, &["iprev-boot"], None);
        st.track(pid);
        // 开机先查私人 DNS / WiFi 探测，不等第一分钟 tick
        st.track(fork_task(&ctx, ForkTask::PrivateDnsTick, None));
        st.track(fork_task(&ctx, ForkTask::WifiCaptiveTick, None));
    }
    watchdog_loop(&ctx, &mut st);
    0
}

// r137: 管理器收尾条件(moduleNeedsReboot)只认 live 目录 update
// 标记：staging 有新版而标记缺失时管理器判不需要重启、软重启
// 按钮不出、标题停「刷写中」。ksud 正常会建标记，缺失即补建
// (只在 staging vc 与 live vc 不同时，防误报待更新)。
fn ensure_update_flag(ctx: &Ctx) {
    let live = PathBuf::from("/data/adb/modules/nora_adblock");
    let staging = PathBuf::from("/data/adb/modules_update/nora_adblock");
    if !live.is_dir() || !staging.join("module.prop").exists() {
        return;
    }
    if live.join("update").exists() {
        return;
    }
    let vc = |p: &Path| {
        kv_file(p)
            .get("versionCode")
            .and_then(|v| v.trim().parse::<i64>().ok())
    };
    let (Some(svc), Some(lvc)) = (
        vc(&staging.join("module.prop")),
        vc(&live.join("module.prop")),
    ) else {
        return;
    };
    if svc != lvc {
        let _ = write_text(&live.join("update"), "");
        svc_log(ctx, "ensure_update_flag: staging pending, update flag restored");
    }
}

fn watchdog_loop(ctx: &Ctx, st: &mut WdState) {
    while !WD_STOP.load(Ordering::Relaxed) {
        ensure_update_flag(ctx);
        st.cfg = Cfg::load(ctx);
        let now = uptime();
        st.reap_orphans();
        // 维护期不拉守护不重挂链：在途 ensure 杀掉，reap/预热照常
        if maintain_active(ctx) {
            if let Some(job) = st.ensure_job {
                svc_log(
                    ctx,
                    &format!("maintain active, killing pending ensure pid={}", job.pid),
                );
                kill_group(job.pid, crate::sys::SIGTERM);
                if let Some(j) = &mut st.ensure_job {
                    j.killed = true;
                }
            }
            st.reap_ensure(ctx, now);
            st.reap_guard(ctx, now);
            st.reap_stop(ctx, now);
            st.panel_warm(ctx, now);
            st.sleep_slices(ctx, 5, false);
            continue;
        }
        if st.cfg.enabled() {
            st.panel_warm(ctx, now);
            if daemon_alive_light(ctx) {
                if st.alive_since == 0 {
                    st.alive_since = now;
                }
                if st.fail > 0 && now - st.alive_since >= 120 {
                    st.fail = 0;
                    let _ = write_text(&ctx.data.join("run/.watchdog_backoff"), "0\n");
                    svc_log(ctx, "daemon stable 120s, crash counter reset");
                }
            } else {
                if st.alive_since != 0 {
                    let up_s = now - st.alive_since;
                    st.alive_since = 0;
                    if up_s < 120 {
                        st.fail += 1;
                        svc_log(
                            ctx,
                            &format!(
                                "daemon died after {up_s}s (short-lived #{}, see daemon.crash.log)",
                                st.fail
                            ),
                        );
                    }
                }
                if st.fail >= 8 {
                    st.cooldown(ctx);
                    st.fail = 0;
                    st.cfg = Cfg::load(ctx);
                    if maintain_active(ctx) || !st.cfg.enabled() {
                        continue;
                    }
                }
            }
            let now = uptime();
            st.reap_ensure(ctx, now);
            if daemon_alive_light(ctx) && st.last_ensure_ok > 0 && now - st.last_ensure_ok < 60 {
                st.ensure_ok = true;
                st.was_running = true;
            } else if st.ensure_job.is_some() {
                // ensure 在途，等 reap
            } else {
                st.spawn_ensure(ctx, now);
            }
            st.guard_poll(ctx);
            // lists 健康时节流免 spawn；计数不够才后台补
            let gap = lists_gap_s(st.lc_block);
            if now - st.last_lists >= gap {
                st.last_lists = now;
                let counts = kv_file(&ctx.data.join("run/counts.env"));
                let get = |k: &str| counts.get(k).and_then(|v| v.trim().parse::<i64>().ok());
                st.lc_block = get("block");
                if !counts_healthy(
                    get("block"),
                    get("allow"),
                    get("wild_block"),
                    get("wild_allow"),
                ) {
                    let pid = fork_task(ctx, ForkTask::ListsEnsure, None)
                        .or_else(|| spawn_adblock(ctx, &["lists-ensure"], None));
                    st.track(pid);
                }
            }
        } else {
            // ENABLED=0 收敛：不拉守护，在途 ensure 先杀，守护还在跑
            // 就异步 stop（30s 节流），面板缓存照常预热
            st.was_running = false;
            st.fail = 0;
            st.alive_since = 0;
            st.ensure_ok = true;
            if let Some(job) = st.ensure_job {
                kill_group(job.pid, crate::sys::SIGTERM);
                if let Some(j) = &mut st.ensure_job {
                    j.killed = true;
                }
            }
            st.reap_ensure(ctx, now);
            st.panel_warm(ctx, now);
            st.reap_stop(ctx, now);
            let mut ds_alive = daemon_alive_light(ctx);
            if !ds_alive && now - st.last_bin_status >= 60 {
                st.last_bin_status = now;
                ds_alive = bin_status_running(ctx);
            }
            if ds_alive && st.stop_job.is_none() && now - st.last_stop_try >= 30 {
                st.last_stop_try = now;
                match fork_task(ctx, ForkTask::StopDaemon, None) {
                    Some(pid) => {
                        st.stop_job = Some(Job {
                            pid,
                            since: now,
                            killed: false,
                        });
                    }
                    None => svc_log(
                        ctx,
                        "stop spawn failed (daemon still running while ENABLED=0)",
                    ),
                }
            }
        }
        // 每分钟 tick：iprev-tick 回调 + minute-tick 内部任务 + 应用名
        let tick_now = uptime();
        if tick_now > 0 && tick_now - st.last_tick >= 60 {
            st.last_tick = tick_now;
            if tick_now - st.last_logs_gate >= 600 {
                st.last_logs_gate = tick_now;
                logs_gate(ctx);
            }
            if st.cfg.enabled() {
                let pid = spawn_self(ctx, &["iprev-tick"], None);
                st.track(pid);
                let pid = fork_task(ctx, ForkTask::MinuteTick, None)
                    .or_else(|| spawn_adblock(ctx, &["minute-tick"], None));
                st.track(pid);
                if tick_now - st.last_appwarm >= 43200 {
                    st.last_appwarm = tick_now;
                    let mut argv: Vec<String> = Vec::new();
                    if crate::util::look_path("nice").is_some() {
                        argv.extend(["nice".into(), "-n".into(), "10".into()]);
                    }
                    argv.extend([
                        ctx.moddir.join("nora-adblockd").to_string_lossy().into_owned(),
                        "app-labels-warm".into(),
                    ]);
                    let pid = spawn_detached(ctx, &argv, None, &[]);
                    st.track(pid);
                }
            }
        }
        // watchdog 每 60 秒探一次：未监听且 ensure 不忙才记 restart
        // 退避（ensure/start 在途不算 restart，防误报守护反复死）
        let wd_now = uptime();
        if wd_now > 0
            && wd_now - st.last_wd >= 60
            && st.cfg.enabled()
            && st.fail < 8
            && wd_now >= st.cooldown_until
        {
            st.last_wd = wd_now;
            let mut busy = st.ensure_job.is_some();
            if !busy {
                let owner = read_lossy(&ctx.data.join("run/.daemon_start.lock/owner"));
                let pid = first_field_i64(&owner);
                if pid > 0 && pid_alive(pid) {
                    busy = true;
                }
            }
            if !daemon_alive_light(ctx) && !bin_status_running(ctx) {
                if busy {
                    svc_log(ctx, "watchdog: daemon down but ensure busy (start in progress), skip restart count");
                } else {
                    let count = read_stamp_i64(&ctx.data.join("run/.watchdog_backoff")) + 1;
                    let _ = write_text(&ctx.data.join("run/.watchdog_backoff"), &format!("{count}\n"));
                    let delay = watchdog_delay_s(count);
                    if delay > 0 {
                        svc_log(
                            ctx,
                            &format!("watchdog: daemon really down (restart #{count}, backoff delay={delay}s), starting after delay"),
                        );
                    } else {
                        svc_log(
                            ctx,
                            &format!("watchdog: daemon really down (restart #{count}, no backoff yet), starting now"),
                        );
                    }
                    // 退避睡分片轮调 guard；关开关/维护立刻停
                    let mut left = delay;
                    while left > 0 && !WD_STOP.load(Ordering::Relaxed) {
                        st.sleep_slices(ctx, 5, false);
                        left -= 5;
                        if !Cfg::load(ctx).enabled() || maintain_active(ctx) {
                            break;
                        }
                        st.guard_poll(ctx);
                    }
                    if Cfg::load(ctx).enabled() {
                        let now2 = uptime();
                        st.reap_ensure(ctx, now2);
                        st.spawn_ensure(ctx, now2);
                    }
                }
            } else {
                let cur = read_stamp_i64(&ctx.data.join("run/.watchdog_backoff"));
                if cur != 0 {
                    let _ = write_text(&ctx.data.join("run/.watchdog_backoff"), "0\n");
                }
                if wd_now - st.last_alive_note >= 1800 {
                    st.last_alive_note = wd_now;
                    let (pid, _, _) = pidfile(ctx);
                    svc_log(
                        ctx,
                        &format!(
                            "watchdog: daemon alive (pid {}), skip restart",
                            if pid > 0 {
                                pid.to_string()
                            } else {
                                String::new()
                            }
                        ),
                    );
                }
            }
        }
        // cloud 自动更新调度：成功每小时查到期，失败 10 分钟重试，
        // 时钟未就绪不消耗检查名额
        let now_s = uptime();
        if now_s - st.cloud_result_at >= 60 {
            st.cloud_result_at = now_s;
            st.cloud_result = kv_first(&ctx.data.join("run/cloud_status.txt"), "result");
        }
        let cloud_gap = cloud_gap_s(&st.cloud_result);
        if now_s - st.last_cloud_check >= cloud_gap {
            if epoch() > 1_704_067_200 {
                st.last_cloud_check = now_s;
                st.cloud_check(ctx);
            } else {
                st.last_cloud_check = now_s - cloud_gap + 60;
            }
        }
        // 退避睡分片，每 5s 轮调 guard，443 回落不迟到
        let s = loop_sleep_s(st.fail, st.ensure_ok);
        if s > 5 {
            st.sleep_slices(ctx, s - 5, true);
        }
        st.sleep_slices(ctx, 5.min(s), false);
    }
    svc_log(
        ctx,
        "watchdog: stop signal received, exiting (service lock released)",
    );
}

// ================= 纯函数单测 =================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabled_exact() {
        assert!(enabled_raw(None));
        assert!(enabled_raw(Some("")));
        assert!(enabled_raw(Some("1")));
        assert!(!enabled_raw(Some("0")));
        assert!(!enabled_raw(Some("10")));
        assert!(!enabled_raw(Some("yes")));
    }

    #[test]
    fn settings_pipe_large_output_and_stderr_fallback() {
        // r184: 管道捕获须并行排空, 输出超 64K 管道缓冲不死锁;
        // stdout 空时退 stderr (cmd 失败行在 stderr)。
        let ctx = Ctx::with_moddir(PathBuf::from("/tmp"));
        let sh = crate::util::look_path("sh").expect("sh");
        let argv = vec![
            sh.to_string_lossy().into_owned(),
            "-c".into(),
            "i=0; while [ $i -lt 5000 ]; do echo captive_portal_http_url=http://conn1.oppomobile.com/generate_204; i=$((i+1)); done".into(),
        ];
        let (rc, out) = run_settings_pipe(&ctx, &argv, 15);
        assert_eq!(rc, 0);
        assert!(out.len() > 65536, "len={}", out.len());
        assert!(out.contains("conn1.oppomobile.com"));
        let argv = vec![
            sh.to_string_lossy().into_owned(),
            "-c".into(),
            "echo 'cmd: Failure calling service settings' >&2; exit 2".into(),
        ];
        let (rc, out) = run_settings_pipe(&ctx, &argv, 15);
        assert_eq!(rc, 2);
        assert!(out.contains("Failure calling service settings"));
    }

    #[test]
    fn settings_pipe_timeout_kills() {
        let ctx = Ctx::with_moddir(PathBuf::from("/tmp"));
        let sh = crate::util::look_path("sh").expect("sh");
        let argv = vec![
            sh.to_string_lossy().into_owned(),
            "-c".into(),
            "sleep 30".into(),
        ];
        let t0 = std::time::Instant::now();
        let (rc, out) = run_settings_pipe(&ctx, &argv, 1);
        assert_eq!(rc, 124);
        assert!(out.contains("timeout"));
        assert!(t0.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn cfg_precedence_and_trim() {
        let map = cfg_map_from(
            "ENABLED=0\nDOT_FILTER = 1 \nEMPTY=\n# comment=1\nENABLED=1\n",
            Some("ENABLED=1\nCLOUD_AUTO=1\nEMPTY=default\n"),
        );
        assert_eq!(map.get("ENABLED").map(|s| s.as_str()), Some("1")); // 末行优先
        assert_eq!(map.get("DOT_FILTER").map(|s| s.as_str()), Some("1"));
        assert_eq!(map.get("CLOUD_AUTO").map(|s| s.as_str()), Some("1")); // 缺键退默认
        assert_eq!(map.get("EMPTY").map(|s| s.as_str()), Some("")); // 显式空不退默认
        assert!(!map.contains_key("# comment"));
    }

    #[test]
    fn kv_first_vs_last() {
        let text = "status=running\nstatus=fail\nresult=ok\r\n";
        assert_eq!(
            parse_kv_text(text, true).get("status").map(|s| s.as_str()),
            Some("running")
        );
        assert_eq!(
            parse_kv_text(text, false).get("status").map(|s| s.as_str()),
            Some("fail")
        );
        assert_eq!(
            parse_kv_text(text, false).get("result").map(|s| s.as_str()),
            Some("ok")
        );
    }

    #[test]
    fn pidfile_formats() {
        assert_eq!(
            parse_pidfile("123 987654 1.6.0\n"),
            (123, "987654".into(), "1.6.0".into())
        );
        assert_eq!(parse_pidfile("123\n"), (123, String::new(), String::new()));
        assert_eq!(parse_pidfile("abc 1 2\n").0, 0);
        assert_eq!(parse_pidfile("").0, 0);
    }

    #[test]
    fn daemon_argv_gate() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(daemon_argv_ok(&v(&[
            "/data/adb/modules/nora_adblock/nora-adblockd",
            "--start"
        ])));
        assert!(daemon_argv_ok(&v(&["nora-adblockd"])));
        assert!(daemon_argv_ok(&[]));
        assert!(!daemon_argv_ok(&v(&[
            "nora-adblockd",
            "fetch",
            "https://x"
        ])));
        assert!(!daemon_argv_ok(&v(&["nora-adblockd", "watchdog"])));
        assert!(!daemon_argv_ok(&v(&["grep", "nora-adblockd"])));
    }

    #[test]
    fn is_current_decisions() {
        // exe 已删/路径不对 = stale
        assert!(!is_current_decision(
            "/x/nora-adblockd (deleted)",
            true,
            "1.6.0",
            "1.6.0",
            Some(10)
        ));
        assert!(!is_current_decision(
            "/x/other",
            false,
            "1.6.0",
            "1.6.0",
            Some(10)
        ));
        // 版本都已知比版本
        assert!(is_current_decision(
            "/x/nora-adblockd",
            true,
            "1.6.0",
            "1.6.0",
            Some(999)
        ));
        assert!(!is_current_decision(
            "/x/nora-adblockd",
            true,
            "1.5.0",
            "1.6.0",
            Some(10)
        ));
        // pidfile 版本未写（启动中）年龄门
        assert!(is_current_decision(
            "/x/nora-adblockd",
            true,
            "",
            "1.6.0",
            Some(30)
        ));
        assert!(!is_current_decision(
            "/x/nora-adblockd",
            true,
            "",
            "1.6.0",
            Some(300)
        ));
        assert!(is_current_decision("/x/nora-adblockd", true, "", "", None));
        // pidfile 有版本、二进制版本读不到 = stale（shell 同口径）
        assert!(!is_current_decision(
            "/x/nora-adblockd",
            true,
            "1.6.0",
            "",
            Some(10)
        ));
    }

    #[test]
    fn backoff_and_sleep() {
        assert_eq!(ensure_backoff_delay(1), 15);
        assert_eq!(ensure_backoff_delay(2), 30);
        assert_eq!(ensure_backoff_delay(3), 60);
        assert_eq!(ensure_backoff_delay(9), 60);
        assert_eq!(watchdog_delay_s(1), 0);
        assert_eq!(watchdog_delay_s(3), 30);
        assert_eq!(watchdog_delay_s(6), 120);
        assert_eq!(loop_sleep_s(0, true), 5);
        assert_eq!(loop_sleep_s(9, true), 5); // 守护已拉起不睡长觉
        assert_eq!(loop_sleep_s(2, false), 15);
        assert_eq!(loop_sleep_s(4, false), 30);
        assert_eq!(loop_sleep_s(6, false), 60);
    }

    #[test]
    fn cloud_and_lists_gaps() {
        assert_eq!(cloud_gap_s("ok"), 3600);
        assert_eq!(cloud_gap_s("running"), 3600);
        assert_eq!(cloud_gap_s(""), 3600);
        assert_eq!(cloud_gap_s("fail"), 600);
        assert_eq!(lists_gap_s(Some(154072)), 120);
        assert_eq!(lists_gap_s(Some(999)), 30);
        assert_eq!(lists_gap_s(None), 30);
        assert!(counts_healthy(Some(1000), Some(20), Some(5), Some(5)));
        assert!(!counts_healthy(Some(999), Some(20), Some(5), Some(5)));
        assert!(!counts_healthy(None, Some(20), Some(5), Some(5)));
    }

    #[test]
    fn cache_ages() {
        assert_eq!(cache_age(100, 160, true), 60);
        assert_eq!(cache_age(0, 160, true), 9999);
        assert_eq!(cache_age(200, 160, true), 9999); // 跨重启负龄
        assert_eq!(cache_age(100, 160, false), 9999);
        assert_eq!(epoch_age(1000, 1060), 60);
        assert_eq!(epoch_age(0, 1060), 9999);
        assert_eq!(epoch_age(2000, 1060), 9999);
    }

    #[test]
    fn job_timeouts() {
        assert_eq!(job_timeout(90, 90, 100, false), JobTimeout::None);
        assert_eq!(job_timeout(91, 90, 100, false), JobTimeout::Term);
        assert_eq!(job_timeout(91, 90, 100, true), JobTimeout::None);
        assert_eq!(job_timeout(101, 90, 100, true), JobTimeout::Kill);
    }

    #[test]
    fn guard_skip_gate() {
        assert!(guard_skip(true, "0", "1", "1", 30));
        assert!(!guard_skip(true, "0", "1", "1", 120)); // 强制复验到期
        assert!(!guard_skip(false, "0", "1", "1", 30)); // 守护死了真调
        assert!(!guard_skip(true, "1", "1", "1", 30));
        assert!(!guard_skip(true, "0", "", "", 30)); // 旧状态无 doq 字段
        assert!(!guard_skip(true, "0", "0", "1", 30));
    }

    fn cloud_base() -> CloudInputs {
        CloudInputs {
            enabled: true,
            cleared: false,
            lock_holder_alive: false,
            running_fresh: false,
            cloud_auto_off: false,
            cloud_rules_off: false,
            boot_pending: false,
            boot_spawn_age: None,
            boot_done: false,
            dirty: false,
            dirty_age_ok: false,
            rules_n: 154072,
            interval_due: Some(false),
        }
    }
    #[test]
    fn cloud_decisions() {
        assert_eq!(cloud_decision(&cloud_base()), CloudAction::None);
        let mut i = cloud_base();
        i.enabled = false;
        i.rules_n = 0;
        assert_eq!(cloud_decision(&i), CloudAction::Skip);
        let mut i = cloud_base();
        i.cleared = true;
        i.rules_n = 0;
        assert_eq!(cloud_decision(&i), CloudAction::Skip);
        let mut i = cloud_base();
        i.lock_holder_alive = true;
        assert_eq!(cloud_decision(&i), CloudAction::Skip);
        let mut i = cloud_base();
        i.boot_pending = true;
        assert_eq!(cloud_decision(&i), CloudAction::SpawnBoot);
        i.boot_spawn_age = Some(60);
        assert_eq!(cloud_decision(&i), CloudAction::Skip); // 10 分钟内不重试
        i.boot_spawn_age = Some(601);
        assert_eq!(cloud_decision(&i), CloudAction::SpawnBoot);
        i.boot_done = true;
        assert_eq!(cloud_decision(&i), CloudAction::None);
        let mut i = cloud_base();
        i.dirty = true;
        i.dirty_age_ok = true;
        assert_eq!(cloud_decision(&i), CloudAction::SpawnDirty);
        let mut i = cloud_base();
        i.rules_n = 50;
        assert_eq!(cloud_decision(&i), CloudAction::SpawnEmpty);
        let mut i = cloud_base();
        i.interval_due = None;
        assert_eq!(cloud_decision(&i), CloudAction::SpawnInterval);
        let mut i = cloud_base();
        i.cloud_auto_off = true;
        i.rules_n = 0;
        assert_eq!(cloud_decision(&i), CloudAction::Skip);
    }

    #[test]
    fn cloud_recover_gate() {
        assert!(!cloud_recover_decision("ok", 1, false, false, 9999));
        assert!(!cloud_recover_decision("running", 10, true, true, 60));
        assert!(cloud_recover_decision("running", 10, true, true, 900));
        assert!(cloud_recover_decision("running", 10, false, false, 60));
        assert!(cloud_recover_decision("running", 10, true, false, 60)); // pid 复用
        assert!(cloud_recover_decision("running", 0, false, false, 0));
    }

    #[test]
    fn lists_file_gate() {
        assert!(lists_file_ok(Some(1000), 1000, 0, 20000));
        assert!(!lists_file_ok(Some(999), 1000, 999999, 20000));
        assert!(lists_file_ok(None, 1000, 20000, 20000));
        assert!(!lists_file_ok(None, 1000, 349, 20000));
    }

    #[test]
    fn night_window() {
        assert_eq!(hhmm_min("23:00"), Some(1380));
        assert_eq!(hhmm_min("07:00"), Some(420));
        assert_eq!(hhmm_min("24:00"), None);
        assert_eq!(hhmm_min("7:00"), None);
        assert_eq!(hhmm_min("23:60"), None);
        // 跨零点 23:00-07:00
        assert!(night_window_at(Some(1380), Some(420), 1410));
        assert!(night_window_at(Some(1380), Some(420), 60));
        assert!(!night_window_at(Some(1380), Some(420), 720));
        assert!(!night_window_at(Some(1380), Some(420), 420));
        // 同日 01:00-05:00
        assert!(night_window_at(Some(60), Some(300), 120));
        assert!(!night_window_at(Some(60), Some(300), 300));
        // 起=止全天关、非法关
        assert!(!night_window_at(Some(60), Some(60), 60));
        assert!(!night_window_at(None, Some(60), 60));
    }

    #[test]
    fn power_lock_stale_matrix() {
        // 活 owner 未超龄：等，不回收
        assert!(!power_lock_stale(123, 1000, 1100, true));
        assert!(!power_lock_stale(123, 1000, 1600, true));
        // owner 死 / 超龄 / 无 owner / 时钟回拨：回收
        assert!(power_lock_stale(123, 1000, 1100, false));
        assert!(power_lock_stale(123, 1000, 1601, true));
        assert!(power_lock_stale(0, 1000, 1100, false));
        assert!(power_lock_stale(123, 0, 1100, true));
        assert!(power_lock_stale(123, 1000, 999, true));
    }

    #[test]
    fn maintain_window() {
        assert!(maintain_active_at(1000, 1000));
        assert!(maintain_active_at(1000, 1179));
        assert!(!maintain_active_at(1000, 1180));
        assert!(!maintain_active_at(1000, 999));
        assert!(!maintain_active_at(0, 1000));
    }

    #[test]
    fn residual_parse() {
        let text = "-P OUTPUT ACCEPT\n-N NORA_ADBLOCK\n-N NORA_AD_IP_a1b2\n-N OTHER_CHAIN\n-A OUTPUT -j NORA_ADBLOCK\n-A OUTPUT -p udp --dport 53 -j RETURN\n-A INPUT -j NORA_ADBLOCK_IN\n-A FORWARD -j NORA_ADBLOCK\n";
        let res = parse_residual("iptables", "mangle", text, &[]);
        // 2 条自有链 + OUTPUT/INPUT 2 条跳转；FORWARD 跳转不算残留
        assert_eq!(res.len(), 4);
        assert!(res.iter().any(|r| r.chain == "NORA_AD_IP_a1b2" && !r.jump));
        assert!(res.iter().any(|r| r.chain == "NORA_ADBLOCK" && r.jump));
        assert!(res.iter().any(|r| r.chain == "NORA_ADBLOCK_IN" && r.jump));
        assert!(!res.iter().any(|r| r.chain == "OTHER_CHAIN"));
        assert!(own_chain("NORA_AD_443_t", &[]));
        assert!(!own_chain("NORA_", &[]));
        assert!(!own_chain("nora_adblock", &[]));
        assert!(own_chain("MYCHAIN_t", &["MYCHAIN".to_string()]));
        assert!(!own_chain("MYCHAINX", &["MYCHAIN".to_string()]));
    }

    #[test]
    fn warm_need_matrix() {
        let base = WarmInputs {
            core_age: 10,
            core_want: 40,
            tools_age: 10,
            tools_want: 40,
            tools_recent: true,
            slow_age: 10,
            slow_want: 25,
            ipblk_age: 10,
            ipblk_want: 50,
            jb_force: false,
            tools_cache_exists: true,
        };
        assert_eq!(warm_needs(&base), WarmNeeds::default());
        let mut i = WarmInputs {
            core_age: 40,
            ..base
        };
        // WarmInputs 非 Copy，逐项构造替代展开
        i.tools_age = 400;
        i.tools_recent = false;
        let n = warm_needs(&i);
        assert!(n.core && n.tools && !n.slow && !n.ipblk);
        let i2 = WarmInputs {
            core_age: 0,
            core_want: 40,
            tools_age: 0,
            tools_want: 40,
            tools_recent: true,
            slow_age: 0,
            slow_want: 25,
            ipblk_age: 99,
            ipblk_want: 50,
            jb_force: false,
            tools_cache_exists: true,
        };
        let n = warm_needs(&i2);
        assert!(n.ipblk && n.core && n.tools); // ipblk 清缓存连带重建
        let i3 = WarmInputs {
            jb_force: true,
            tools_cache_exists: false,
            ..i2
        };
        let n = warm_needs(&i3);
        assert!(n.core && n.tools);
    }

    #[test]
    fn restart_result_format() {
        let ok = restart_result_body(
            true,
            "",
            123,
            "1.6.0",
            "1.6.0",
            "1.6.0",
            "1.6.0",
            None,
            Some("/data/adb/modules/nora_adblock/nora-adblockd"),
            "2026-12-17 03:00:00",
        );
        assert!(ok.starts_with("ok=1\npid=123\n"));
        assert!(ok.contains("exe=/data/adb/modules/nora_adblock/nora-adblockd\n"));
        assert!(ok.ends_with("at=2026-12-17 03:00:00\n"));
        let err = restart_result_body(
            false,
            "verify failed: x",
            0,
            "",
            "1.6.0",
            "1.6.0",
            "",
            None,
            None,
            "t",
        );
        assert!(err.starts_with("ok=0\nerror=verify failed: x\npid=\n"));
        assert!(!err.contains("exe="));
    }

    #[test]
    fn tz_mapping() {
        assert_eq!(tz_posix("Asia/Shanghai"), Some("CST-8"));
        assert_eq!(tz_posix("Asia/Tokyo"), Some("JST-9"));
        assert_eq!(tz_posix("UTC"), Some("UTC0"));
        assert_eq!(tz_posix("Europe/Berlin"), None);
    }
}
