//! r122 第二批 Rust 化：self-check / diag-export / config-export /
//! config-import / clear-cloud / clear-dns-cache / clear-private-dns /
//! doctor。逐字兼容 adblock.sh 对应段（sec_self_check 2713、
//! diag-export 4377、doctor 5109、clear-* 5196、config-export/import
//! 8441、cfg_value_ok 1431）的 stdout 与退出码，面板按原样解析。
//!
//! 与 shell 版的差异（有意、见交付报告）：
//! - self-check 缺键表不再含 PANEL_ACCENT（r116 规范配置已删该键，
//!   旧表恒报 check_config=warn）；其余 8 键不变。
//! - diag-export 额外带 daemon.crash.log（存在时）与 watchdog.txt
//!   （watchdog 退避/重启计数/service pid/last_exit），旧包缺这两样，
//!   崩溃循环在诊断包里看不见。status.txt 仍走 shell status（sec_status
//!   + ipblk_status 无 Rust 等价入口），self-check.txt 用本模块现算。
//! - 诊断/配置打包与 sha256 自研全 Rust（archive.rs：ustar tar +
//!   gzip + sha256），不再依赖外部 tar/gzip/sha256sum。
//! - 其余外部命令（settings/ndc/iptables/ss/netstat/curl/ps）只读
//!   系统状态，一律 argv 数组 exec，绝不拼 shell 字符串。
//! - config-import 的校验（白名单条目/链接/大小/已知键+值域/doh 与
//!   名单校验/档位归一/DOT·DOH 安全门/回滚）与 shell 同口径移植，
//!   不得弱化；cfg 键表从 cfg_known_key/cfg_value_ok 逐键搬。
use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ---------- 上下文（与 hot.rs/panel.rs 同口径：env 覆盖供沙箱） ----------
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
        if top.is_file() { top } else {
            let alt = self.moddir.join("bin/nora-adblockd-arm64");
            if alt.is_file() { alt } else { top }
        }
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
/// shell nora_now：本地时间，年份 <2024（开机时钟未就绪）报
/// clock-not-ready(+开机秒数)，不写假时间。
fn nora_now() -> String {
    let t = now();
    let (y, ..) = crate::tz::local_parts(t);
    if y < 2024 {
        let up = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split('.').next().and_then(|v| v.parse::<i64>().ok()))
            .unwrap_or(0);
        format!("clock-not-ready(+{up}s)")
    } else {
        crate::tz::format_local(t)
    }
}
fn read_lossy(p: &Path) -> String {
    std::fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}
fn trim_cfg(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
}
/// grep -m1 '^key=' | cut -d= -f2-（首行胜，值不剥空格、只去行尾 CR 由 lines 处理）
fn kv_first(text: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    for line in text.lines() {
        if let Some(v) = line.strip_prefix(&prefix) {
            return v.trim_end_matches('\r').to_string();
        }
    }
    String::new()
}
fn kv_file_first(p: &Path, key: &str) -> String {
    kv_first(&read_lossy(p), key)
}

/// cfg_get：$DATA/config 优先（重复键末行胜、显式空值不退默认），
/// 键不存在才退 $MODDIR/data/config。键/值剥空格/tab/CR。
fn cfg_get(ctx: &Ctx, key: &str) -> String {
    let user = ctx.data.join("config");
    let dflt = ctx.moddir.join("data/config");
    let same = user == dflt
        || (user.exists()
            && dflt.exists()
            && std::fs::canonicalize(&user).ok() == std::fs::canonicalize(&dflt).ok());
    let files: Vec<&Path> = if same {
        vec![&user]
    } else {
        vec![&user, &dflt]
    };
    for f in files {
        let text = read_lossy(f);
        let mut found: Option<String> = None;
        for line in text.lines() {
            let l = trim_cfg(line);
            let Some(rest) = l.strip_prefix(key) else {
                continue;
            };
            let rest = trim_cfg(rest);
            if let Some(v) = rest.strip_prefix('=') {
                found = Some(trim_cfg(v).to_string());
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
fn nora_enabled(ctx: &Ctx) -> bool {
    cfg_get_or(ctx, "ENABLED", "1") == "1"
}
fn ipblk_mode(ctx: &Ctx) -> String {
    match cfg_get_or(ctx, "IPBLK_MODE", "1").as_str() {
        m @ ("0" | "1" | "2") => m.to_string(),
        _ => "1".to_string(),
    }
}

// ---------- 外部命令（argv 数组，禁拼 shell） ----------
/// shell 入口补的 PATH 顺序：ksu/magisk/system/xbin 在继承 PATH 之前。
fn find_tool(name: &str) -> Option<PathBuf> {
    let is_exec = |p: &Path| {
        std::fs::metadata(p)
            .map(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };
    if name.contains('/') {
        let p = PathBuf::from(name);
        return is_exec(&p).then_some(p);
    }
    let mut dirs: Vec<PathBuf> = [
        "/data/adb/ksu/bin",
        "/data/adb/magisk",
        "/system/bin",
        "/system/xbin",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Ok(path) = std::env::var("PATH") {
        dirs.extend(path.split(':').filter(|d| !d.is_empty()).map(PathBuf::from));
    }
    dirs.push(PathBuf::from("/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    for d in dirs {
        let p = d.join(name);
        if is_exec(&p) {
            return Some(p);
        }
    }
    None
}
/// 跑命令取 stdout（stderr 丢弃，同 shell 2>/dev/null）；返回 (stdout, 成功)
fn run_out(name: &str, args: &[&str]) -> (String, bool) {
    // r180 跨进程 gate (自检读链不绕上限)
    // r201: 只读命令门控只等 300ms + 硬超时 2s, 自检不与
    // apply 抢锁排队 (0113 REJ 撞锁形态); 其余长命令 30s。
    let is_ipt = crate::ipt::is_ipt_bin(name);
    let _slot = if is_ipt {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_millis(300)) {
            Some(g) => Some(g),
            None => return (String::new(), false),
        }
    } else { None };
    let Some(bin) = find_tool(name) else {
        return (String::new(), false);
    };
    let timeout = if is_ipt || matches!(name, "settings" | "ss" | "netstat" | "ps" | "getprop") {
        std::time::Duration::from_secs(2)
    } else {
        std::time::Duration::from_secs(30)
    };
    let mut child = match std::process::Command::new(&bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return (String::new(), false),
    };
    // stdout 独立线程读, 防大输出填满管道死锁。
    let mut pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(p) = pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return (String::new(), false);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return (String::new(), false),
        }
    };
    let buf = reader.join().unwrap_or_default();
    (String::from_utf8_lossy(&buf).into_owned(), status.success())
}
fn settings_get(key: &str) -> String {
    let (out, _) = run_out("settings", &["get", "global", key]);
    out.trim_matches(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n')
        .to_string()
}
/// 同步跑 adblock.sh 子命令（status/force-stop 等无 Rust
/// 等价入口的低频路径），stdout 可选落文件；env 与本进程 ctx 对齐。
fn run_adblock(ctx: &Ctx, args: &[&str], stdout_file: Option<&Path>) -> bool {
    let script = ctx.moddir.join("nora-adblockd");
    if !script.is_file() {
        // shell 重定向先建空文件再跑命令，脚本缺失时文件也在
        if let Some(p) = stdout_file {
            let _ = std::fs::File::create(p);
        }
        return false;
    }
    let stdout: std::process::Stdio = match stdout_file {
        Some(p) => match std::fs::File::create(p) {
            Ok(f) => f.into(),
            Err(_) => return false,
        },
        None => std::process::Stdio::null(),
    };
    std::process::Command::new(&script)
        .args(args)
        .env("NORA_MODDIR", &ctx.moddir)
        .env("NORA_DATA_DIR", &ctx.data)
        .env("NORA_ADBLOCK_DIR", &ctx.data)
        .env("NORA_LIST_DIR", &ctx.listdir)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
/// 后台拉起 adblock.sh 子命令（经自身 --detach 关继承 fd，同 nora_detach）
fn spawn_adblock_detached(ctx: &Ctx, args: &[&str]) {
    let script = ctx.moddir.join("nora-adblockd");
    if !script.is_file() {
        return;
    }
    let exe = crate::util::self_exe_string(&(ctx.bin()));
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--detach")
        .arg("--")
        .arg(&script)
        .args(args);
    cmd.env("NORA_MODDIR", &ctx.moddir)
        .env("NORA_DATA_DIR", &ctx.data)
        .env("NORA_ADBLOCK_DIR", &ctx.data)
        .env("NORA_LIST_DIR", &ctx.listdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = cmd.spawn();
}
fn append_daemon_log(ctx: &Ctx, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ctx.data.join("log/daemon.log"))
    {
        let _ = writeln!(f, "{line}");
    }
}
fn reload_trigger(ctx: &Ctx) {
    let _ = std::fs::write(ctx.data.join("run/reload.trigger"), format!("{}\n", now()));
}
fn rand_token() -> String {
    // nora_rand_token：pid-epoch-8位hex(urandom)
    let mut buf = [0u8; 4];
    let hex = match std::fs::File::open("/dev/urandom").and_then(|mut f| {
        use std::io::Read;
        f.read_exact(&mut buf)
    }) {
        Ok(()) => buf.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        Err(_) => format!("{:08x}", (now() as u64) ^ (std::process::id() as u64) << 16),
    };
    format!("{}-{}-{}", std::process::id(), now(), hex)
}
/// nora_unique_dir：$DATA/<prefix>.XXXXXX 唯一目录
fn unique_dir(data: &Path, prefix: &str) -> Option<PathBuf> {
    // r222: 临时目录进 run/, 不占 data 顶层
    let run = data.join("run");
    let _ = std::fs::create_dir_all(&run);
    for _ in 0..32 {
        let p = run.join(format!("{prefix}.{}", rand_token()));
        if std::fs::create_dir(&p).is_ok() {
            return Some(p);
        }
    }
    // 回退 pid+单调毫秒+随机（同 shell 回退口径）
    let p = run.join(format!(
        "{prefix}.{}.{}.{}",
        std::process::id(),
        crate::sys::now_unix_ms(),
        rand_token()
    ));
    std::fs::create_dir_all(&p).ok().map(|_| p)
}

// ---------- 目录锁（nora_file_lock / cfg_lock 同格式 holder="pid ts token"） ----------
struct DirLock {
    dir: PathBuf,
    tok: String,
}
impl DirLock {
    /// stale 只认 holder 已死（或 holder 空/非法连续 5 次未变），最多等约
    /// wait_iters*0.1 秒。短锁 50（5s）、cfg 锁 100（10s）。
    fn acquire(dir: PathBuf, wait_iters: u32) -> Option<DirLock> {
        let tok = rand_token();
        let mut empty = 0u32;
        for i in 0..wait_iters {
            if std::fs::create_dir(&dir).is_ok() {
                let _ = std::fs::write(
                    dir.join("holder"),
                    format!("{} {} {}\n", std::process::id(), now(), tok),
                );
                return Some(DirLock { dir, tok });
            }
            let holder = read_lossy(&dir.join("holder"));
            let pid: i64 = holder
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let reclaim = if pid > 0 {
                empty = 0;
                !Path::new(&format!("/proc/{pid}")).exists()
            } else {
                empty += 1;
                empty >= 5
            };
            if reclaim && read_lossy(&dir.join("holder")) == holder {
                let stale =
                    PathBuf::from(format!("{}.stale.{}", dir.display(), std::process::id()));
                if std::fs::rename(&dir, &stale).is_ok() {
                    let _ = std::fs::remove_dir_all(&stale);
                }
                empty = 0;
            }
            let _ = i;
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        None
    }
}
impl Drop for DirLock {
    fn drop(&mut self) {
        // token 对不上说明锁已被接管，不删别人的锁
        if read_lossy(&self.dir.join("holder"))
            .trim_end()
            .ends_with(&self.tok)
        {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

// ---------- 守护进程识别（daemon_pid_owned/current_pid/is_running 口径） ----------
fn pidfile_fields(ctx: &Ctx) -> Vec<String> {
    read_lossy(&ctx.data.join("run/daemon.pid"))
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}
fn pid_owned(ctx: &Ctx, pid: &str) -> bool {
    if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if exe.is_empty() {
        return false;
    }
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_string();
    let bin = ctx.bin().to_string_lossy().into_owned();
    let exe_ok = exe == bin
        || exe.ends_with("/modules/nora_adblock/nora-adblockd")
        || exe.ends_with("/modules_update/nora_adblock/nora-adblockd")
        || exe.ends_with("/nora_adblock_temproot/nora-adblockd");
    if !exe_ok {
        return false;
    }
    // fetch/probe/parse-rules 与守护同 exe，只认 --start/无参（r85）
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
        .unwrap_or_default();
    if cmd.contains("nora-adblockd ") && !cmd.contains("nora-adblockd --start") {
        let tail = cmd.rsplit("nora-adblockd").next().unwrap_or("").trim();
        if !tail.is_empty() && tail != "--start" {
            return false;
        }
    }
    true
}
fn current_pid(ctx: &Ctx) -> String {
    let pid = pidfile_fields(ctx).into_iter().next().unwrap_or_default();
    if pid_owned(ctx, &pid) {
        pid
    } else {
        String::new()
    }
}
fn is_running(ctx: &Ctx) -> bool {
    if !current_pid(ctx).is_empty() {
        return true;
    }
    // pidfile 失效时 /proc 全扫兜底（daemon_pids 口径，exe 先行）
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_digit()) && pid_owned(ctx, &name)
            {
                return true;
            }
        }
    }
    false
}
fn pidfile_version(ctx: &Ctx) -> String {
    pidfile_fields(ctx).get(2).cloned().unwrap_or_default()
}
fn version_like(v: &str) -> bool {
    // shell glob [0-9]*.[0-9]*.[0-9]*
    let b = v.as_bytes();
    if b.is_empty() || !b[0].is_ascii_digit() {
        return false;
    }
    let mut dots = 0;
    for i in 1..b.len() {
        if b[i] == b'.' && i + 1 < b.len() && b[i + 1].is_ascii_digit() {
            dots += 1;
        }
    }
    dots >= 2
}
fn binary_version(ctx: &Ctx) -> String {
    let cache = ctx.data.join("run/.binver");
    let bin = ctx.bin();
    if bin.is_file() && cache.is_file() {
        let newer = match (std::fs::metadata(&bin), std::fs::metadata(&cache)) {
            (Ok(b), Ok(c)) => match (b.modified(), c.modified()) {
                (Ok(bt), Ok(ct)) => bt > ct,
                _ => false,
            },
            _ => false,
        };
        if !newer {
            let v = read_lossy(&cache)
                .lines()
                .next()
                .unwrap_or("")
                .trim_end_matches('\r')
                .to_string();
            if version_like(&v) {
                return v;
            }
        }
    }
    if !bin.is_file() {
        return String::new();
    }
    // 本进程就是该二进制：版本即内嵌值，不再 spawn 自己（shell 版会跑
    // --version，结果相同）；写 .binver 与 shell 同口径。
    let same = std::fs::canonicalize(crate::util::self_exe_path(&bin))
        .ok()
        .zip(std::fs::canonicalize(&bin).ok())
        .map(|(a, b)| a == b)
        .unwrap_or(false);
    if same {
        let v = crate::paths::DAEMON_VERSION.to_string();
        let _ = std::fs::write(&cache, format!("{v}\n"));
        return v;
    }
    // 旧二进制无 parse-rules 时 --version 会落默认分支起守护，绝不裸调
    let has = std::fs::read(&bin)
        .map(|b| b.windows(11).any(|w| w == b"parse-rules"))
        .unwrap_or(false);
    if !has {
        return String::new();
    }
    let (out, ok) = run_out(&bin.to_string_lossy(), &["--version"]);
    let v = out
        .lines()
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == ' ' || c == '\r')
        .to_string();
    if ok && version_like(&v) {
        let _ = std::fs::write(&cache, format!("{v}\n"));
        v
    } else {
        String::new()
    }
}
fn module_version(ctx: &Ctx) -> String {
    let mut v = String::new();
    for line in read_lossy(&ctx.moddir.join("module.prop")).lines() {
        if let Some(rest) = line.strip_prefix("version=") {
            v = rest.trim_end_matches('\r').to_string();
        }
    }
    v
}
fn latest_started_version(ctx: &Ctx) -> String {
    let mut ver = String::new();
    for suffix in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        for line in read_lossy(&crate::paths::data_path(&ctx.data, suffix)).lines() {
            if let Some(pos) = line.rfind("started: version=") {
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
fn running_version(ctx: &Ctx) -> String {
    // current_daemon_ok：pidfile pid 归属对 + exe 是当前二进制（非
    // deleted）+ pidfile 版本与二进制版本一致（无 pidfile 版本时
    // 年龄 <120s 认正在起来）。
    let pid = current_pid(ctx);
    if pid.is_empty() {
        return String::new();
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if exe.ends_with("(deleted)") {
        return String::new();
    }
    let bin = ctx.bin().to_string_lossy().into_owned();
    let bin_real = std::fs::canonicalize(&bin)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| bin.clone());
    if exe != bin && exe != bin_real {
        return String::new();
    }
    let pv = pidfile_version(ctx);
    let bv = binary_version(ctx);
    if !pv.is_empty() && !bv.is_empty() {
        return if pv == bv { pv } else { String::new() };
    }
    if pv.is_empty() {
        // daemon_pid_age_s：uptime - starttime/100
        let age = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| {
                let close = s.rfind(')')?;
                s[close + 1..]
                    .split_whitespace()
                    .nth(19)
                    .and_then(|v| v.parse::<i64>().ok())
            })
            .map(|start| {
                let up: i64 = read_lossy(Path::new("/proc/uptime"))
                    .split('.')
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                (up - start / 100).max(0)
            });
        return match age {
            None => pv,
            Some(a) if a < 120 => pv,
            _ => String::new(),
        };
    }
    String::new()
}
fn count_domains(p: &Path) -> i64 {
    // grep -v '^[[:space:]]*#' -v '^[[:space:]]*$' | wc -l
    let Ok(bytes) = std::fs::read(p) else {
        return 0;
    };
    if bytes.is_empty() {
        return 0;
    }
    let mut n = 0i64;
    for line in bytes.split(|b| *b == b'\n') {
        let t = match line
            .iter()
            .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c))
        {
            Some(i) => &line[i..],
            None => continue,
        };
        if !t.is_empty() && t[0] != b'#' {
            n += 1;
        }
    }
    n
}
fn counts_cached(ctx: &Ctx, key: &str, fallback: &Path) -> i64 {
    let counts = ctx.data.join("run/counts.env");
    if counts.is_file() && fallback.is_file() {
        let newer = match (std::fs::metadata(fallback), std::fs::metadata(&counts)) {
            (Ok(f), Ok(c)) => match (f.modified(), c.modified()) {
                (Ok(ft), Ok(ct)) => ft > ct,
                _ => false,
            },
            _ => false,
        };
        if newer {
            return count_domains(fallback);
        }
    }
    let v = kv_file_first(&counts, key);
    if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) {
        v.parse().unwrap_or(0)
    } else {
        count_domains(fallback)
    }
}
fn loaded_rules(ctx: &Ctx) -> i64 {
    // counts.env block= / blocked_stats rules=（date 非今天不采信），
    // 两份都在取 mtime 新的；都没有回退日志 rules= 最后匹配。
    let digits = |s: &str| -> i64 {
        let d: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        d.parse().unwrap_or(0)
    };
    let c = digits(&kv_file_first(&ctx.data.join("run/counts.env"), "block"));
    let stats = read_lossy(&ctx.data.join("run/blocked_stats"));
    let date = kv_first(&stats, "date");
    let today = crate::tz::format_local_date(now());
    let b = if !date.is_empty() && date != today {
        0
    } else {
        digits(&kv_first(&stats, "rules"))
    };
    if c > 0 && b > 0 {
        let stats_newer = match (
            std::fs::metadata(ctx.data.join("run/blocked_stats")),
            std::fs::metadata(ctx.data.join("run/counts.env")),
        ) {
            (Ok(s), Ok(k)) => match (s.modified(), k.modified()) {
                (Ok(st), Ok(kt)) => st > kt,
                _ => false,
            },
            _ => false,
        };
        return if stats_newer { b } else { c };
    }
    if c > 0 {
        return c;
    }
    if b > 0 {
        return b;
    }
    let mut rl = 0i64;
    for suffix in [
        "daemon.log.3",
        "daemon.log.2",
        "daemon.log.1",
        "daemon.log",
        "daemon.stderr",
    ] {
        for line in read_lossy(&crate::paths::data_path(&ctx.data, suffix)).lines() {
            if line.contains("started: version=") || line.contains("lists reloaded:") {
                if let Some(pos) = line.rfind("rules=") {
                    let num: String = line[pos + 6..]
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if let Ok(v) = num.parse::<i64>() {
                        rl = v;
                    }
                }
            }
        }
    }
    rl
}
fn ip6_state() -> &'static str {
    if Path::new("/system/bin/ip6tables").exists() && find_tool("/system/bin/ip6tables").is_some() {
        "ok"
    } else if find_tool("ip6tables").is_some() {
        "ok"
    } else {
        "missing"
    }
}
fn dot_rule_present() -> &'static str {
    // r175: 三态。旧版忽略成功标志, xtables锁占>1s输出为空与
    // 真没有853不可区分, 误报 dot=false。两族都读不到返回 "?"。
    let mut readable = false;
    for b in ["iptables", "ip6tables"] {
        if find_tool(b).is_none() {
            continue;
        }
        let (out, ok) = run_out(b, &["-w", "1", "-t", "mangle", "-S", "NORA_ADBLOCK"]);
        if ok {
            readable = true;
        }
        if crate::rules::chain_has_dot_rule(&out) {
            return "1";
        }
    }
    if readable { "0" } else { "?" }
}
fn dot_rule_source(ctx: &Ctx, present: &str) -> String {
    // r173: present 由调用方算好传入（旧版内部再跑两条 iptables，
    // 自检一轮重复 exec，中低端面板卡）。
    if present != "1" {
        return "missing".to_string();
    }
    let meta = ctx.data.join("run/rules.meta");
    if !meta.is_file() {
        return "unknown".to_string();
    }
    let mv = kv_file_first(&meta, "version");
    let mp = kv_file_first(&meta, "pid");
    let src = kv_file_first(&meta, "dot_rule");
    let bv = binary_version(ctx);
    if src.is_empty() || mv != bv {
        return "unknown".to_string();
    }
    if mp.is_empty() || !mp.chars().all(|c| c.is_ascii_digit()) {
        return "stale".to_string();
    }
    if Path::new(&format!("/proc/{mp}")).is_dir() && pid_owned(ctx, &mp) {
        src
    } else if src == "independent" && is_running(ctx) {
        src
    } else {
        "stale".to_string()
    }
}

// ---------- cfg 已知键 + 值域（cfg_known_key/cfg_value_ok 逐键移植） ----------
fn cfg_known_key(k: &str) -> bool {
    matches!(
        k,
        "ENABLED"
            | "DNS_FILTER"
            | "DNS_CAPTURE_ROOT"
            | "SNI_FILTER"
            | "QUIC_FILTER"
            | "LOGGING"
            | "CLOUD_RULES"
            | "CLOUD_AUTO"
            | "MONET"
            | "LIQUID_GLASS"
            | "BLUR"
            | "DOT_FILTER"
            | "DOH_FILTER"
            | "DOH_WATCH"
            | "SNI_REASM"
            | "BLOCK_OBSERVE"
            | "BLOCK_OBSERVE_UID"
            | "CONN_LOG"
            | "IPBLOCK_ENABLE"
            | "IPBLK_NET_BYPASS"
            | "IPBLOCK_NEG_SEED"
            | "IPBLOCK_DOH"
            | "NIGHT_IP_OFF"
            | "PRIVATE_DNS_AUTO"
            | "WIFI_CAPTIVE_FIX" | "LEARN_AI"
            | "IPBLOCK_NEG_FORCE"
            | "QUIC_INITIAL_KEEP"
            | "REQUIRE_EXACT_SYNC"
            | "RULE_DROP_GUARD"
            | "BLOCK_OBSERVE_KEEP"
            | "IPBLK_MODE"
            | "IPBLK_MAX"
            | "TEMP_ALLOW_MIN"
            | "CONN_LOG_KEEP"
            | "CONN_LOG_MAX"
            | "QUIC_MODE"
            | "QUIC_EXEMPT_PACKAGES"
            | "THEME_MODE"
            | "CLOUD_INTERVAL_HOURS"
            | "PANEL_BG"
            | "PANEL_BG_OPACITY"
            | "PANEL_ACCENT"
            | "PANEL_BG_BLUR"
            | "PROXY_UIDS"
            | "PROXY_PACKAGES"
            | "PROXY_MARKS"
            | "PANEL_PORT"
            | "RULE_DROP_GUARD_PCT"
            | "RULE_DROP_GUARD_MIN"
            | "IPBLK_CHAIN4"
            | "IPBLK_CHAIN6"
            | "IPBLOCK_SET4"
            | "IPBLOCK_SET6"
            | "IPBLOCK_UPSTREAM"
            | "IPBLOCK_UPSTREAM2"
            | "IPBLOCK_TTL_MIN"
            | "IPBLOCK_TTL_MAX"
            | "IPBLOCK_BUDGET_S"
            | "IPBLOCK_CONCURRENCY"
            | "IPBLOCK_ALLOW_MAX"
            | "IPBLOCK_INTERVAL_H"
            | "IPBLOCK_NEG_TTL_S"
            | "IPBLOCK_NEG_JITTER_S"
            | "CLOUD_LOCK_STALE_S"
            | "CLOUD_PROXY_WAIT_S"
            | "CLOUD_UPDATE_MAX_S"
            | "RESTART_LOG_WAIT"
            | "QUICD_QUEUE"
            | "NIGHT_START"
            | "NIGHT_END"
            | "NIGHT_SAVED_MODE"
            | "CLOUD_SOURCE"
    )
}
fn cfg_value_ok(k: &str, v: &str) -> bool {
    if !cfg_known_key(k) {
        return false;
    }
    let num = |lo: i64, hi: i64| -> bool {
        !v.is_empty()
            && v.chars().all(|c| c.is_ascii_digit())
            && v.parse::<i64>()
                .map(|n| n >= lo && n <= hi)
                .unwrap_or(false)
    };
    match k {
        "ENABLED" | "DNS_FILTER" | "DNS_CAPTURE_ROOT" | "SNI_FILTER" | "QUIC_FILTER"
        | "LOGGING" | "CLOUD_RULES" | "CLOUD_AUTO" | "MONET" | "LIQUID_GLASS" | "BLUR"
        | "DOT_FILTER" | "DOH_FILTER" | "DOH_WATCH" | "SNI_REASM" | "BLOCK_OBSERVE"
        | "BLOCK_OBSERVE_UID" | "CONN_LOG" | "IPBLOCK_ENABLE" | "IPBLK_NET_BYPASS"
        | "IPBLOCK_NEG_SEED" | "IPBLOCK_DOH" | "IPBLOCK_NEG_FORCE" | "QUIC_INITIAL_KEEP"
        | "REQUIRE_EXACT_SYNC" | "RULE_DROP_GUARD" | "NIGHT_IP_OFF" | "PRIVATE_DNS_AUTO"
        | "WIFI_CAPTIVE_FIX" | "LEARN_AI" => matches!(v, "0" | "1"),
        "CLOUD_SOURCE" => {
            v == "auto"
                || (!v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        }
        "NIGHT_START" | "NIGHT_END" => {
            let b = v.as_bytes();
            b.len() == 5
                && b[2] == b':'
                && b[..2].iter().all(|c| c.is_ascii_digit())
                && b[3..].iter().all(|c| c.is_ascii_digit())
                && v[..2].parse::<i64>().map(|h| h <= 23).unwrap_or(false)
                && v[3..].parse::<i64>().map(|m| m <= 59).unwrap_or(false)
        }
        "IPBLK_MODE" | "QUIC_MODE" => matches!(v, "0" | "1" | "2"),
        "NIGHT_SAVED_MODE" => matches!(v, "" | "1" | "2"),
        "THEME_MODE" => matches!(v, "auto" | "light" | "dark" | "oled" | "warm"),
        "PANEL_BG" => matches!(
            v,
            "aurora" | "sunset" | "ocean" | "forest" | "graphite" | "none" | "custom"
        ),
        // shell: ''|*[!0-9]*|????* 拒绝（长度>=4 拒），再 <=100
        "PANEL_BG_OPACITY" | "PANEL_BG_BLUR" => v.len() <= 3 && num(0, 100),
        "PANEL_ACCENT" => v.len() == 6 && v.chars().all(|c| c.is_ascii_hexdigit()),
        "QUIC_EXEMPT_PACKAGES" | "PROXY_PACKAGES" => {
            v.is_empty()
                || (!v.starts_with(',')
                    && !v.ends_with(',')
                    && !v.contains(",,")
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ',')))
        }
        "PROXY_UIDS" | "PROXY_MARKS" => {
            !v.is_empty()
                && !v.starts_with(',')
                && !v.ends_with(',')
                && !v.contains(",,")
                && v.chars().all(|c| c.is_ascii_digit() || c == ',')
        }
        // 链名拼进 iptables/restore，只认 NORA_ 前缀安全名，<=28
        "IPBLK_CHAIN4" | "IPBLK_CHAIN6" | "IPBLOCK_SET4" | "IPBLOCK_SET6" => {
            v.len() > 5
                && v.len() <= 28
                && v.starts_with("NORA_")
                && v.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        }
        "IPBLOCK_UPSTREAM" | "IPBLOCK_UPSTREAM2" => {
            !v.is_empty()
                && v.contains('.')
                && !v.starts_with('.')
                && !v.ends_with('.')
                && !v.contains("..")
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        }
        "BLOCK_OBSERVE_KEEP" => num(1, 90),
        "IPBLK_MAX" => v == "0" || num(32, 65535),
        "TEMP_ALLOW_MIN" => num(0, 1440),
        "CONN_LOG_KEEP" => num(60, 86400),
        "CONN_LOG_MAX" => num(10, 2000),
        "CLOUD_INTERVAL_HOURS" | "IPBLOCK_INTERVAL_H" => num(1, 720),
        "PANEL_PORT" => num(1024, 65535),
        "RULE_DROP_GUARD_PCT" => num(0, 100),
        "RULE_DROP_GUARD_MIN" | "IPBLOCK_ALLOW_MAX" => num(0, 1_000_000),
        "IPBLOCK_TTL_MIN" | "IPBLOCK_TTL_MAX" | "IPBLOCK_NEG_TTL_S" => num(0, 604800),
        "IPBLOCK_BUDGET_S" => num(1, 600),
        "IPBLOCK_CONCURRENCY" => num(1, 256),
        "IPBLOCK_NEG_JITTER_S"
        | "CLOUD_LOCK_STALE_S"
        | "CLOUD_PROXY_WAIT_S"
        | "CLOUD_UPDATE_MAX_S"
        | "RESTART_LOG_WAIT" => num(0, 3600),
        "QUICD_QUEUE" => num(0, 65535),
        _ => false,
    }
}

// ---------- 名单/DoH 校验（validate_list/doh_hosts_bad/doh_nets_bad 同口径） ----------
fn valid_domain_line(d: &str) -> bool {
    // ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$
    let labels: Vec<&str> = d.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}
/// 归一化用户名单（kind=white|block）；block 含 @@ 例外行整表拒绝。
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
        if !valid_domain_line(&d) || (exc && kind == "block") {
            return None;
        }
        out.push_str(&d);
        out.push('\n');
    }
    Some(out)
}
fn doh_deny_hit(text: &str) -> Option<String> {
    // grep -Eio '(^|\.)(alipay|tenpay|unionpay|wechat|weixin|xiaomi|oppo|oneplus|mi|heytap)\.com$'
    const DENY: [&str; 10] = [
        "alipay", "tenpay", "unionpay", "wechat", "weixin", "xiaomi", "oppo", "oneplus", "mi",
        "heytap",
    ];
    for line in text.lines() {
        let low = line.to_ascii_lowercase();
        for d in DENY {
            let suffix = format!("{d}.com");
            if low == suffix {
                return Some(line.to_string());
            }
            if low.ends_with(&format!(".{suffix}")) {
                let start = line.len() - suffix.len() - 1;
                return Some(line[start..].to_string());
            }
        }
    }
    None
}
/// 通过返回 None，问题返回原因（doh_hosts_bad 同文案）
fn doh_hosts_bad(path: &Path) -> Option<String> {
    let text = read_lossy(path);
    if text.is_empty() {
        return Some("doh_hosts 为空".to_string());
    }
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !valid_domain_line(line) {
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
/// doh_nets_bad：不存在视为通过；v4 /24~/32、v6 /64~/128 最小前缀门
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
        if f.len() != 2 || !matches!(f[0], "4" | "6") {
            return Some(format!("bad nets line: {line}"));
        }
        let p: Vec<&str> = f[1].split('/').collect();
        let pf: i64 = match p.get(1).and_then(|s| {
            if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
                s.parse().ok()
            } else {
                None
            }
        }) {
            Some(n) => n,
            None => return Some(format!("bad nets line: {line}")),
        };
        let ok = if f[0] == "4" {
            v4_ok(p[0]) && (24..=32).contains(&pf)
        } else {
            v6_ok(p[0]) && (64..=128).contains(&pf)
        };
        if !ok {
            return Some(format!("bad nets line: {line}"));
        }
    }
    None
}
fn safety_ok(text: &str) -> bool {
    for raw in text.lines() {
        let t = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut d = t.to_ascii_lowercase();
        if d.ends_with('.') {
            d.pop();
        }
        // ^\*+(\.\*+)+$ 拒绝（纯通配）
        if d.split('.')
            .all(|l| !l.is_empty() && l.chars().all(|c| c == '*'))
            && d.contains('.')
        {
            return false;
        }
        let labels: Vec<&str> = d.split('.').collect();
        let ok = labels.len() >= 2
            && labels.iter().all(|l| {
                let b = l.as_bytes();
                !b.is_empty()
                    && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit() || b[0] == b'*')
                    && (b[b.len() - 1].is_ascii_lowercase()
                        || b[b.len() - 1].is_ascii_digit()
                        || b[b.len() - 1] == b'*')
                    && l.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '*' || c == '-'
                    })
            });
        if !ok {
            return false;
        }
    }
    true
}
fn app_rules_ok(text: &str) -> bool {
    for line in text.lines() {
        let t = line.trim_start_matches(|c| c == ' ' || c == '\t');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // awk -F '[ \t]+'：首尾分隔符产生空字段，NF 随之变 4 而拒绝
        let mut fields: Vec<&str> = Vec::new();
        let mut cur = 0usize;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b' ' || bytes[i] == b'\t' {
                fields.push(&line[cur..i]);
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                    i += 1;
                }
                cur = i;
            } else {
                i += 1;
            }
        }
        fields.push(&line[cur..]);
        if fields.len() != 3 {
            return false;
        }
        if fields[0].is_empty()
            || !fields[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
        {
            return false;
        }
        if fields[1].is_empty()
            || !fields[1].chars().all(|c| c.is_ascii_digit())
            || fields[1].parse::<i64>().map(|n| n < 10000).unwrap_or(true)
        {
            return false;
        }
        if !matches!(fields[2], "allow" | "block") {
            return false;
        }
    }
    true
}
/// doh-check：缺表自动生成（内置端点 + 云端黑名单 dns/doh/dot 域），
/// 校验后写 doh_state.txt。返回 (成功, 输出行)
fn doh_check(ctx: &Ctx) -> (bool, String) {
    let hosts_path = ctx.data.join("lists/doh_hosts.txt");
    if std::fs::metadata(&hosts_path).map(|m| m.len()).unwrap_or(0) == 0 {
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
        let mut out = String::from("# 由 nora-adblockd 自动生成（1.4.2-fix54）；可在设置里编辑\n");
        let mut push = |s: &str, out: &mut String, seen: &mut HashSet<String>| {
            let t = s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
            if !t.is_empty() && !t.starts_with('#') && seen.insert(t.to_string()) {
                out.push_str(t);
                out.push('\n');
            }
        };
        for b in BUILTIN {
            push(b, &mut out, &mut seen);
        }
        // sed 's/^!//' blocklist | grep -aiE '(^|\.)(dns|doh|dot)[.-][a-z0-9.-]+$' | head -2000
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
                        && after < low.len()
                        && matches!(low.as_bytes()[after], b'.' | b'-')
                        && low[after + 1..].chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-'
                        })
                        && after + 1 < low.len()
                    {
                        break true;
                    }
                    from = pos + 1;
                }
            });
            if hit {
                taken += 1;
                push(l, &mut out, &mut seen);
            }
        }
        let _ = crate::util::write_file_atomic(&hosts_path, out.as_bytes());
    }
    if std::fs::metadata(&hosts_path).map(|m| m.len()).unwrap_or(0) == 0 {
        return (
            false,
            "error: 端点表生成失败（blocklist.txt 可能还没拉下来，先在云端规则里点一次立即更新）"
                .to_string(),
        );
    }
    let err = doh_hosts_bad(&hosts_path).or_else(|| doh_nets_bad(&ctx.data.join("lists/doh_nets.txt")));
    if let Some(e) = err {
        return (false, format!("error: {e}"));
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
    (true, format!("ok hosts={h} nets={n}"))
}
fn glob_match(pat: &str, s: &str) -> bool {
    // * -> .*，? -> .，其余字面（dot-precheck _in_wild 口径）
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
fn in_list(d: &str, path: &Path) -> bool {
    for raw in read_lossy(path).lines() {
        let no_comment = raw.split('#').next().unwrap_or("");
        let cleaned: String = no_comment
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\r'))
            .collect();
        let l = cleaned.strip_prefix('!').unwrap_or(&cleaned);
        if l.is_empty() {
            continue;
        }
        if l == d
            || (l.len() < d.len() && d.ends_with(l) && d.as_bytes()[d.len() - l.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}
fn in_wild(d: &str, path: &Path) -> bool {
    for raw in read_lossy(path).lines() {
        let no_comment = raw.split('#').next().unwrap_or("");
        let cleaned: String = no_comment
            .chars()
            .filter(|c| !matches!(c, ' ' | '\t' | '\r'))
            .collect();
        let l = cleaned.strip_prefix('!').unwrap_or(&cleaned);
        if !l.is_empty() && glob_match(l, d) {
            return true;
        }
    }
    false
}
/// dot-precheck：返回 (成功, 输出行)。error: 开头即失败。
fn dot_precheck(ctx: &Ctx) -> (bool, String) {
    let mut pd = settings_get("private_dns_specifier");
    if pd.ends_with('.') {
        pd.pop();
    }
    let pm = settings_get("private_dns_mode");
    if pm != "hostname" {
        return (
            true,
            format!("ok: private_dns_mode={pm}（非 hostname，无断网风险）"),
        );
    }
    if pd.is_empty() || pd == "null" {
        return (
            true,
            "warn: private_dns_mode=hostname 但没有 specifier，系统可能用自动模式".to_string(),
        );
    }
    if in_list(&pd, &ctx.data.join("lists/user_whitelist.txt"))
        || in_list(&pd, &ctx.data.join("lists/safety_whitelist.txt"))
        || in_wild(&pd, &ctx.data.join("lists/safety_whitelist.txt"))
        || in_wild(&pd, &ctx.listdir.join("allow_wildcard.txt"))
    {
        return (
            true,
            format!("ok: 系统私人 DNS = {pd}（在放行名单/通配符里，不会被拦）"),
        );
    }
    for f in [
        ctx.data.join("lists/doh_hosts.txt"),
        ctx.listdir.join("blocklist.txt"),
        ctx.data.join("lists/user_blocklist.txt"),
    ] {
        if in_list(&pd, &f) {
            return (
                false,
                format!(
                    "error: 系统私人 DNS = {pd}，正在拦截表里（{}）；开启 DoT 拦截会断网。请先改成 off 或换一个解析器",
                    f.display()
                ),
            );
        }
    }
    (true, format!("ok: 系统私人 DNS = {pd}（不在拦截表里）"))
}

// ---------- self-check（sec_self_check 2713） ----------
/// r169: 守护 uptime 秒（pidfile pid 的 /proc stat starttime
/// 对 /proc/uptime）；pid 不明/读不到 -1。判定口径与 diag 共用
/// crate::diag::*_verdict 纯函数，防面板自检与 SUMMARY 漂移。
fn daemon_uptime_s(ctx: &Ctx) -> i64 {
    let pid = current_pid(ctx);
    if pid.is_empty() {
        return -1;
    }
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return -1;
    };
    let Some(close) = stat.rfind(')') else {
        return -1;
    };
    let Some(start_ticks) = stat[close + 1..]
        .split_whitespace()
        .nth(19)
        .and_then(|v| v.parse::<i64>().ok())
    else {
        return -1;
    };
    let up: i64 = read_lossy(Path::new("/proc/uptime"))
        .split('.')
        .next()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    (up - start_ticks / 100).max(0)
}

fn self_check_text(ctx: &Ctx) -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let bin = binary_version(ctx);
    let run = latest_started_version(ctx);
    let module = module_version(ctx);
    let rv = running_version(ctx);
    // r169 新增判定共用：总开关/守护存活/uptime 只算一次。
    let enabled = nora_enabled(ctx);
    let alive = is_running(ctx);
    let uptime_s = daemon_uptime_s(ctx);
    if !alive {
        line("check_version=skip".into());
        line("reason_version=守护未运行".into());
    } else if !bin.is_empty() && bin == module && !rv.is_empty() && rv == module {
        line("check_version=ok".into());
        line(format!("reason_version={module}"));
    } else {
        line("check_version=warn".into());
        line(format!(
            "reason_version=版本不一致：binary={} module={} running={} log={}",
            if bin.is_empty() { "?" } else { &bin },
            if module.is_empty() { "?" } else { &module },
            if rv.is_empty() { "?" } else { &rv },
            if run.is_empty() { "?" } else { &run }
        ));
    }
    line(format!("version_bin={bin}"));
    line(format!("version_running={rv}"));
    line(format!("version_log={run}"));
    line(format!("version_module={module}"));
    let rules_env = ctx.data.join("run/rules.env");
    // r173: 自愈在判定之前（旧版判定后才自愈，第一次自检恒报
    // install_failed，第二次才正常）。
    if enabled && alive {
        crate::ipt::heal_rules_env(&ctx.data);
    }
    let ro = kv_file_first(&rules_env, "ok");
    let lr = loaded_rules(ctx);
    let ip6 = ip6_state();
    let bl = counts_cached(ctx, "block", &ctx.listdir.join("blocklist.txt"));
    line(format!("rules_loaded={lr}"));
    line(format!("rules_disk={bl}"));
    line(format!("ip6tables={ip6}"));
    if lr == 0 && bl < 1000 {
        line("check_rules=fail".into());
        line("reason_rules=blocklist_empty_cloud_pending".into());
    } else if ro == "1" && lr > 0 {
        line("check_rules=ok".into());
        line(format!("reason_rules={lr} 条"));
    } else if lr == 0 && bl > 0 {
        if alive && ro == "1" {
            line("check_rules=warn".into());
            line("reason_rules=loaded_unknown".into());
            line("rules_loaded_unknown=1".into());
        } else {
            line("check_rules=fail".into());
            line("reason_rules=rules_not_loaded".into());
        }
    } else if ip6 == "missing" {
        line("check_rules=warn".into());
        line("reason_rules=missing_ip6tables".into());
    } else if ro == "0"
        && alive
        && kv_file_first(&rules_env, "reason") == "applying"
        && crate::sys::now_unix() - kv_file_first(&rules_env, "at").parse::<i64>().unwrap_or(0)
            < 600
    {
        // r175: apply 进行中 (at 600s 内) 只 skip 不报异常;
        // 旧版只认 uptime<120, vivo apply 撞锁数分钟全转 fail。
        line("check_rules=skip".into());
        line("reason_rules=apply 进行中，链还在建".into());
    } else if ro == "0" && alive && uptime_s >= 0 && uptime_s < 120 {
        // r173: 刚开机 apply 还在建链（临时 root 更慢），ok=0 是
        // 上一轮/装包旧账，先 skip 不报 fail。
        line("check_rules=skip".into());
        line(format!(
            "reason_rules=守护刚起 {uptime_s}s 链还在建，rules.env 旧账 {} 未判",
            kv_file_first(&rules_env, "reason")
        ));
    } else {
        line(
            match ro.as_str() {
                "1" => "check_rules=ok",
                "0" => "check_rules=fail",
                _ => "check_rules=skip",
            }
            .into(),
        );
        line(format!(
            "reason_rules={}",
            kv_file_first(&rules_env, "reason")
        ));
    }
    line(format!(
        "rules_failed={}",
        kv_file_first(&rules_env, "failed")
    ));
    // NFQUEUE 绑定数（0-3 去重）；文件不可读 skip。r169: 旧口径
    // >=2 即 ok（shell case [2-9]*），缺一半队列也报正常；改
    // enabled 时四队列齐全才 ok，disabled skip，刚起 <120s
    // 样本不足 skip（diag::queues_verdict）。
    let nfq_path = Path::new("/proc/net/netfilter/nfnetlink_queue");
    let q: Option<usize> = std::fs::read_to_string(nfq_path).ok().map(|text| {
        let mut seen: HashSet<&str> = HashSet::new();
        for l in text.lines() {
            if let Some(first) = l.split_whitespace().next() {
                if matches!(first, "0" | "1" | "2" | "3") {
                    seen.insert(first);
                }
            }
        }
        seen.len()
    });
    {
        let (verdict, reason) = crate::diag::queues_verdict(enabled, alive, uptime_s, q);
        line(format!("check_queues={verdict}"));
        line(format!("reason_queues={reason}"));
    }
    let bl = counts_cached(ctx, "block", &ctx.listdir.join("blocklist.txt"));
    line(
        if bl < 1000 {
            "check_blocklist=fail"
        } else {
            "check_blocklist=ok"
        }
        .into(),
    );
    line(format!("blocklist={bl}"));
    line(format!("reason_blocklist={bl} 条"));
    if ctx.data.join("lists/doh_hosts.txt").is_file() || ctx.data.join("lists/doh_nets.txt").is_file() {
        if doh_check(ctx).0 {
            line("check_doh=ok".into());
            line("reason_doh=ok".into());
        } else {
            line("check_doh=fail".into());
            line("reason_doh=doh-check 失败：见 doh_state.txt".into());
        }
    } else if cfg_get_or(ctx, "DOH_FILTER", "0") == "1" {
        line("check_doh=warn".into());
        line("reason_doh=缺规则文件，开关重开".into());
    } else {
        line("check_doh=skip".into());
        line(
            "reason_doh=未开启"
                .into(),
        );
    }
    let df = cfg_get(ctx, "DOT_FILTER");
    let dp = dot_rule_present();
    let ds = dot_rule_source(ctx, dp);
    if df == "1" {
        line(format!("dot_rule_present={dp}"));
        line(format!("dot_rule_source={ds}"));
        if !dot_precheck(ctx).0 {
            line("check_dot=fail".into());
            line("reason_dot=私人 DNS 在拦截表".into());
        } else if dp == "?" {
            line("check_dot=skip".into());
            line("reason_dot=853 不可读（锁占用）".into());
        } else if dp != "1"
            && kv_file_first(&ctx.data.join("run/rules.env"), "reason") == "applying"
        {
            line("check_dot=skip".into());
            line("reason_dot=建链中".into());
        } else if dp != "1" && (!alive || (uptime_s >= 0 && uptime_s < 120)) {
            // r173: 临时 root 开机实拍 uptime=16s 链还没建完就报
            // DoT 警告 present=0。刚起/守护未运行只 skip。
            line("check_dot=skip".into());
            line(format!(
                "reason_dot=守护刚起 {uptime_s}s 链还在建，853 规则未判 present={dp} source={ds}"
            ));
        } else if dp != "1" {
            line("check_dot=warn".into());
            line(
                "reason_dot=853 规则缺失，重启守护".into(),
            );
        } else if ds != "independent" {
            line("check_dot=warn".into());
            line("reason_dot=853 已拦".into());
        } else {
            line("check_dot=ok".into());
            line("reason_dot=853 已拦".into());
        }
    } else {
        line("check_dot=skip".into());
        line(format!("dot_rule_present={dp}"));
        line(format!("dot_rule_source={ds}"));
        line("reason_dot=853 已拦".into());
    }
    // 缺键表：PANEL_ACCENT 已随 r116 规范配置删除，不再报缺（旧表恒 warn）
    let cfg_text = read_lossy(&ctx.data.join("config"));
    let mut miss = String::new();
    for k in [
        "DOT_FILTER",
        "DOH_FILTER",
        "DOH_WATCH",
        "SNI_REASM",
        "QUIC_MODE",
        "QUIC_FILTER",
        "QUIC_EXEMPT_PACKAGES",
        "PANEL_BG_BLUR",
    ] {
        let present = cfg_text.lines().any(|l| {
            let t = l.trim_start_matches(|c| c == ' ' || c == '\t');
            t.strip_prefix(k)
                .map(|rest| {
                    rest.trim_start_matches(|c| c == ' ' || c == '\t')
                        .starts_with('=')
                })
                .unwrap_or(false)
        });
        if !present {
            miss.push(' ');
            miss.push_str(k);
        }
    }
    if miss.is_empty() {
        line("check_config=ok".into());
        line("reason_config=ok".into());
    } else {
        line("check_config=warn".into());
        line(format!("config_missing={miss}"));
        line(format!("reason_config=缺失键：{miss}"));
    }
    let cloud = ctx.data.join("run/cloud_status.txt");
    let cst = kv_file_first(&cloud, "status");
    let cerr = kv_file_first(&cloud, "error");
    let csf = kv_file_first(&cloud, "sources_fail");
    let crs = kv_file_first(&cloud, "running_since");
    match cst.as_str() {
        "ok" => {
            // r169: ok 看新鲜度，last_success_ts 超过
            // 2*interval+6h warn（自动更新长期没再成功）。
            let interval_h: i64 = cfg_get_or(ctx, "CLOUD_INTERVAL_HOURS", "12")
                .parse()
                .unwrap_or(12);
            let last_ts: i64 = kv_file_first(&cloud, "last_success_ts")
                .parse()
                .unwrap_or(0);
            match crate::diag::cloud_stale_age("ok", last_ts, now(), interval_h) {
                Some(age) => {
                    line("check_cloud=warn".into());
                    line(format!(
                        "reason_cloud=云端 ok 但已陈旧：last_success 距今 {}h（interval={}h，阈值 2*interval+6h），自动更新长期没再成功",
                        age / 3600,
                        interval_h.clamp(1, 720)
                    ));
                }
                None => {
                    line("check_cloud=ok".into());
                    line("reason_cloud=ok".into());
                }
            }
        }
        "partial" => {
            line("check_cloud=warn".into());
            line(format!(
                "reason_cloud=部分成功：白名单源未拉到，沿用旧份（sources_fail={}）",
                if csf.is_empty() { "0" } else { &csf }
            ));
        }
        "fail" => {
            line("check_cloud=warn".into());
            line(format!(
                "reason_cloud={}",
                if cerr.is_empty() {
                    "更新失败（旧名单保留）"
                } else {
                    &cerr
                }
            ));
        }
        "busy" => {
            line("check_cloud=warn".into());
            line(format!(
                "reason_cloud=另一轮更新正在进行（{}）",
                if cerr.is_empty() { "busy" } else { &cerr }
            ));
        }
        "running" => {
            let crts: i64 = kv_file_first(&cloud, "running_ts").parse().unwrap_or(0);
            let crpid: i64 = kv_file_first(&cloud, "running_pid").parse().unwrap_or(0);
            let crs_disp = if crs.is_empty() { "?" } else { &crs };
            if crpid > 0 && !Path::new(&format!("/proc/{crpid}")).exists() {
                line("check_cloud=warn".into());
                line(format!("reason_cloud=上次更新中断（进程已退出，开始于 {crs_disp}），旧名单保留，重新更新即可"));
            } else if crts > 0 && now() - crts > 300 {
                line("check_cloud=warn".into());
                line(format!(
                    "reason_cloud=更新疑似卡住（已 {} 秒，开始于 {crs_disp}），看门狗会终止并保留旧名单",
                    now() - crts
                ));
            } else if bl < 1000 {
                line("check_cloud=warn".into());
                line(format!(
                    "reason_cloud=更新进行中且名单为空（开始于 {crs_disp}），完成前不拦截"
                ));
            } else {
                line("check_cloud=ok".into());
                line(format!("reason_cloud=更新进行中（开始于 {crs_disp}）"));
            }
        }
        "" => {
            line("check_cloud=skip".into());
            line("reason_cloud=无 cloud_status".into());
        }
        other => {
            line("check_cloud=warn".into());
            line(format!("reason_cloud=未知状态 {other}"));
        }
    }
    // ---- r169 新增六项（diag1511 漏报面）：daemon/chains/bypass/
    // ipblk/captive/box。判定全走 crate::diag 纯函数与 SUMMARY
    // 同口径；数据只读现成文件（.status_slow.env/boxproxy.state/
    // captive_ips.txt/ipblk.apply/ipblock.state）+ 每族 4 条
    // iptables（-S OUTPUT/-S 链/-C REJ/-L -v -x 链计数）。
    {
        let (verdict, reason) = crate::diag::daemon_verdict(enabled, alive, uptime_s);
        line(format!("check_daemon={verdict}"));
        line(format!("reason_daemon={reason}"));
    }
    let slow_text = read_lossy(&ctx.data.join("run/.status_slow.env"));
    let boxstate_text = read_lossy(&ctx.data.join("run/boxproxy.state"));
    // chains + bypass 共用一次链采集（总开关关/守护未运行不跑命令）
    let mut chain4_info = crate::diag::ChainInfo::default();
    let mut chain6_info = crate::diag::ChainInfo::default();
    let mut rej4: Option<bool> = None;
    let mut rej6: Option<bool> = None;
    let mut sni_pkts: Option<i64> = None;
    let mut connmark_hits: Option<i64> = None;
    let mut connmark_set_hits: Option<i64> = None;
    // r171: captive bypass MARK 命中 (与 diag 同口径, 共用 lv 计数)
    let mut captive_hits: Option<u64> = None;
    let mut connbytes_on_chain = false;
    if enabled && alive {
        let proxy_marks =
            crate::diag::proxy_marks_from_config(&cfg_get(ctx, "PROXY_MARKS"));
        // r173 中低端: v4/v6 两族并行采集 (xtables 锁分族不互斥),
        // 自检 8 条 iptables 串行在 vivo 上要数秒, 面板打开就卡。
        let collect = |bin: &str| {
            let (mangle_out, mangle_ok) =
                run_out(bin, &["-w", "1", "-t", "mangle", "-S", "OUTPUT"]);
            let (chain, _) = run_out(bin, &["-w", "1", "-t", "mangle", "-S", "NORA_ADBLOCK"]);
            let (_, rej_ok) = run_out(
                bin,
                &["-w", "1", "-t", "filter", "-C", "OUTPUT", "-j", "NORA_ADBLOCK_REJ"],
            );
            let (lv, _) = run_out(
                bin,
                &["-w", "1", "-t", "mangle", "-L", "NORA_ADBLOCK", "-v", "-n", "-x"],
            );
            let readable = mangle_ok || !mangle_out.trim().is_empty();
            let hook = crate::diag::output_has_jump(&mangle_out, "NORA_ADBLOCK");
            let info = crate::diag::ChainInfo {
                readable,
                hook,
                nfqueue_rules: crate::diag::chain_nfqueue_rules(&chain),
                order_bad: hook
                    && crate::boxproxy::output_order_insert_pos(
                        &mangle_out,
                        &["NORA_ADBLOCK"],
                        &proxy_marks,
                    )
                    .is_some(),
            };
            (info, readable.then_some(rej_ok), lv)
        };
        let ((info4, r4, lv4), (info6, r6, lv6)) = std::thread::scope(|sc| {
            let h4 = sc.spawn(|| collect("iptables"));
            let h6 = sc.spawn(|| collect("ip6tables"));
            (
                h4.join().unwrap_or_default(),
                h6.join().unwrap_or_default(),
            )
        });
        chain4_info = info4;
        rej4 = r4;
        chain6_info = info6;
        rej6 = r6;
        let mut sni_total = 0i64;
        let mut hits_total = 0i64;
        let mut set_total = 0i64;
        let mut captive_total = 0u64;
        let mut live_readable = false;
        for lv in [&lv4, &lv6] {
            if lv.contains("connbytes") {
                connbytes_on_chain = true;
            }
            if !lv.trim().is_empty() {
                live_readable = true;
                let (sni, hits, set_hits) = crate::diag::parse_sni_connmark(lv);
                sni_total += sni;
                hits_total += hits;
                set_total += set_hits;
                captive_total += crate::diag::parse_captive_mark_hits(lv);
            }
        }
        if live_readable {
            sni_pkts = Some(sni_total);
            connmark_hits = Some(hits_total);
            connmark_set_hits = Some(set_total);
            captive_hits = Some(captive_total);
        } else {
            // 链计数读不到时 hits 回退慢缓存，SNI 包数无来源
            // 保持 None -> bypass skip 样本不足，不误报。
            connmark_hits = kv_first(&slow_text, "connmark_allow_hits").parse().ok();
        }
    }
    {
        // v6 预期面读慢缓存（ipv6_default_route/global_addr）；
        // 慢缓存缺失时保守不判 v6，reason 里注明。
        let v6_expected = kv_first(&slow_text, "ipv6_default_route") == "1"
            && kv_first(&slow_text, "ipv6_global_addr")
                .parse::<i64>()
                .unwrap_or(0)
                > 0;
        let (verdict, mut reason) = crate::diag::chains_verdict(
            enabled,
            alive,
            uptime_s,
            chain4_info,
            Some(chain6_info),
            rej4,
            rej6,
            v6_expected,
        );
        if enabled && alive && slow_text.trim().is_empty() {
            reason.push_str("（.status_slow.env 缺失，v6 预期面未判）");
        }
        line(format!("check_chains={verdict}"));
        line(format!("reason_chains={reason}"));
    }
    {
        let (verdict, reason) =
            crate::diag::bypass_verdict(enabled, alive, uptime_s, sni_pkts, connmark_hits, connbytes_on_chain, connmark_set_hits);
        line(format!("check_bypass={verdict}"));
        line(format!("reason_bypass={reason}"));
    }
    {
        let stats = crate::diag::parse_refresh_stats(
            &read_lossy(&ctx.data.join("run/ipblock.state")),
            &String::from_utf8_lossy(&tail_bytes(&ctx.data.join("log/ipblk.log"), 100_000)),
        );
        let applied: Option<i64> =
            kv_file_first(&ctx.data.join("run/ipblk.apply"), "applied_total")
                .parse()
                .ok();
        let (refreshing, _, _, _) = crate::panel::ipblk_refresh_state(&ctx.data);
        let (verdict, reason) = crate::diag::ipblk_verdict(
            enabled,
            &ipblk_mode(ctx),
            uptime_s,
            count_domains(&ctx.data.join("run/ipblock.list")),
            applied,
            &stats,
            refreshing,
        );
        line(format!("check_ipblk={verdict}"));
        line(format!("reason_ipblk={reason}"));
    }
    {
        let fix_on = cfg_get_or(ctx, "WIFI_CAPTIVE_FIX", "1") != "0";
        let server = if enabled && fix_on {
            // r182: vivo server 恒 null, 实际主机在 http_url
            crate::diag::captive_effective_server(
                &settings_get("captive_portal_server"),
                &settings_get("captive_portal_http_url"),
            )
        } else {
            String::new()
        };
        // r195: Box 不在场探测直连, bypass hits=0 不 warn
        let box_present = match (
            kv_first(&boxstate_text, "boxproxy").as_str(),
            kv_first(&slow_text, "boxproxy").as_str(),
        ) {
            ("present", _) | (_, "present") => Some(true),
            ("absent", _) | (_, "absent") => Some(false),
            _ => None,
        };
        let (verdict, reason) = crate::diag::captive_verdict(
            enabled,
            fix_on,
            Some(&server),
            crate::rules::load_captive_ips(&ctx.data).len(),
            uptime_s,
            captive_hits,
            box_present,
        );
        line(format!("check_captive={verdict}"));
        line(format!("reason_captive={reason}"));
    }
    {
        let present = match (
            kv_first(&boxstate_text, "boxproxy").as_str(),
            kv_first(&slow_text, "boxproxy").as_str(),
        ) {
            ("present", _) | (_, "present") => Some(true),
            ("absent", _) | (_, "absent") => Some(false),
            _ => None,
        };
        let mode = {
            let m = kv_first(&boxstate_text, "mode");
            if !m.is_empty() {
                m
            } else {
                kv_first(&slow_text, "box_mode")
            }
        };
        let (verdict, reason) = crate::diag::box_verdict(
            enabled,
            present,
            &kv_first(&boxstate_text, "exemptions"),
            &mode,
        );
        line(format!("check_box={verdict}"));
        line(format!("reason_box={reason}"));
    }
    // r197 耗电检测：守护 CPU 均值（utime+stime / uptime）+ RSS，
    // 电池整机功耗（current_now×voltage_now，整机口径非模块独占，
    // 面板文案如实标注）。CPU 均值 >5% warn、>20% fail。
    {
        let (verdict, reason, kv) = power_check(ctx, alive, uptime_s);
        line(format!("check_power={verdict}"));
        line(format!("reason_power={reason}"));
        for l in kv {
            line(l);
        }
    }
    // r219: AI 自学习自检行 (开关/样本/AI拦截/条目)。
    {
        let cfg_text = std::fs::read_to_string(ctx.data.join("config")).unwrap_or_default();
        let on = kv_first(&cfg_text, "LEARN_AI") != "0";
        let stats = std::fs::read_to_string(ctx.data.join("run/learnai.stats")).unwrap_or_default();
        let samples = kv_first(&stats, "learnai_samples");
        let blocks = kv_first(&stats, "learnai_blocks");
        let entries = kv_first(&stats, "learnai_entries");
        let (verdict, reason) = if !on {
            ("skip", "已关闭".to_string())
        } else if samples.is_empty() {
            ("skip", "学习中，暂无样本".to_string())
        } else {
            ("ok", format!("样本{samples} AI拦{blocks} 条目{entries}"))
        };
        line(format!("check_learnai={verdict}"));
        line(format!("reason_learnai={reason}"));
    }
    // r220: 进程/文件智能清理自检行 (面板界面未动, 自检/诊断可见)。
    {
        let pc = std::fs::read_to_string(ctx.data.join("run/proc_cleanup.state")).unwrap_or_default();
        let fc = std::fs::read_to_string(ctx.data.join("run/file_cleanup.state")).unwrap_or_default();
        let reason = format!(
            "进程清{}项(僵尸{}/iptables{}/restore{}/旧守护{}) 文件清{}项{}字节(日志{}/临时{}/缓存{})",
            kv_first(&pc, "total"), kv_first(&pc, "zombies"),
            kv_first(&pc, "iptables"), kv_first(&pc, "restore"),
            kv_first(&pc, "old_daemon"), kv_first(&fc, "total"),
            kv_first(&fc, "bytes"), kv_first(&fc, "logs"),
            kv_first(&fc, "temp"), kv_first(&fc, "cache")
        );
        line("check_cleanup=ok".to_string());
        line(format!("reason_cleanup={reason}"));
    }
    out
}

/// 电池整机功耗 mW：current_now 单位 uA、voltage_now 单位 uV，
/// 符号各厂商不一取绝对值；任一缺失/为 0 返回 None。
fn power_mw(current_ua: i64, voltage_uv: i64) -> Option<i64> {
    if current_ua == 0 || voltage_uv <= 0 {
        return None;
    }
    Some((current_ua.unsigned_abs() as i128 * voltage_uv as i128 / 1_000_000_000) as i64)
}

fn power_check(ctx: &Ctx, alive: bool, uptime_s: i64) -> (&'static str, String, Vec<String>) {
    let mut kv = Vec::new();
    // 电池：遍历 power_supply 找 type=Battery。
    let (mut cap, mut status, mut mw) = (String::new(), String::new(), None);
    if let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") {
        for e in rd.flatten() {
            let p = e.path();
            let ty = read_lossy(&p.join("type")).trim().to_string();
            if ty != "Battery" {
                continue;
            }
            cap = read_lossy(&p.join("capacity")).trim().to_string();
            status = read_lossy(&p.join("status")).trim().to_string();
            let cur: i64 = read_lossy(&p.join("current_now")).trim().parse().unwrap_or(0);
            let vol: i64 = read_lossy(&p.join("voltage_now")).trim().parse().unwrap_or(0);
            mw = power_mw(cur, vol).or_else(|| {
                let pw: i64 = read_lossy(&p.join("power_now")).trim().parse().unwrap_or(0);
                if pw != 0 { Some(pw.unsigned_abs() as i64 / 1000) } else { None }
            });
            break;
        }
    }
    kv.push(format!("power_battery_pct={cap}"));
    kv.push(format!("power_battery_status={status}"));
    kv.push(format!(
        "power_device_mw={}",
        mw.map(|v| v.to_string()).unwrap_or_default()
    ));
    if !alive {
        kv.push("power_daemon_cpu_pct=".into());
        kv.push("power_daemon_rss_kb=".into());
        return ("skip", "守护未运行".into(), kv);
    }
    let pid = current_pid(ctx);
    let (mut cpu_pct, mut rss_kb) = (None::<f64>, 0i64);
    if !pid.is_empty() {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(close) = stat.rfind(')') {
                let f: Vec<&str> = stat[close + 1..].split_whitespace().collect();
                let ticks: i64 = [11usize, 12]
                    .iter()
                    .filter_map(|i| f.get(*i).and_then(|v| v.parse::<i64>().ok()))
                    .sum();
                if uptime_s > 0 && ticks > 0 {
                    cpu_pct = Some(ticks as f64 / 100.0 / uptime_s as f64 * 100.0);
                }
            }
        }
        for l in read_lossy(Path::new(&format!("/proc/{pid}/status"))).lines() {
            if let Some(v) = l.strip_prefix("VmRSS:") {
                rss_kb = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
        }
    }
    kv.push(format!(
        "power_daemon_cpu_pct={}",
        cpu_pct.map(|v| format!("{v:.2}")).unwrap_or_default()
    ));
    kv.push(format!("power_daemon_rss_kb={rss_kb}"));
    let cpu_s = cpu_pct.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "?".into());
    let batt_s = if cap.is_empty() {
        String::new()
    } else {
        format!(
            " · 电池{cap}%{}",
            mw.map(|v| format!(" · 整机{v}mW")).unwrap_or_default()
        )
    };
    let reason = format!(
        "CPU {cpu_s} · {:.0}MB{batt_s}",
        rss_kb as f64 / 1024.0
    );
    let verdict = match cpu_pct {
        Some(v) if v > 20.0 => "fail",
        Some(v) if v > 5.0 => "warn",
        Some(_) => "ok",
        None => "skip",
    };
    (verdict, reason, kv)
}
pub fn self_check_cmd() -> i32 {
    print!("{}", self_check_text(&Ctx::new()));
    0
}

// ---------- doctor（5109） ----------
fn perm_string(p: &Path) -> String {
    // ls -ld/-l 第一列 + owner + group（awk $1,$3,$4）
    let Ok(m) = std::fs::metadata(p) else {
        return String::new();
    };
    let mode = m.mode();
    let mut s = String::new();
    s.push(if m.is_dir() {
        'd'
    } else if m.file_type().is_symlink() {
        'l'
    } else {
        '-'
    });
    for (bit, ch) in [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ] {
        s.push(if mode & bit != 0 { ch } else { '-' });
    }
    // setuid/setgid/sticky 覆盖 x 位（ls 口径）
    let mut chars: Vec<char> = s.chars().collect();
    if mode & 0o4000 != 0 {
        chars[3] = if mode & 0o100 != 0 { 's' } else { 'S' };
    }
    if mode & 0o2000 != 0 {
        chars[6] = if mode & 0o010 != 0 { 's' } else { 'S' };
    }
    if mode & 0o1000 != 0 {
        chars[9] = if mode & 0o001 != 0 { 't' } else { 'T' };
    }
    let name_of = |id: u32, file: &str| -> String {
        for line in read_lossy(Path::new(file)).lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(id) {
                return f[0].to_string();
            }
        }
        match id {
            0 => "root".to_string(),
            1000 => "system".to_string(),
            2000 => "shell".to_string(),
            _ => id.to_string(),
        }
    };
    format!(
        "{} {} {}",
        chars.into_iter().collect::<String>(),
        name_of(m.uid(), "/etc/passwd"),
        name_of(m.gid(), "/etc/group")
    )
}
fn panel_port(ctx: &Ctx) -> String {
    let p = std::env::var("PANEL_PORT")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg_get(ctx, "PANEL_PORT"));
    if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
        p
    } else {
        "8891".to_string()
    }
}
fn port_listening(ctx: &Ctx) -> bool {
    let port = panel_port(ctx);
    // port_listening() 用 cfg_get_or PANEL_PORT 8891（不看 env），与
    // doctor 主流程的 ${PANEL_PORT:-cfg} 略有别，照搬各自口径。
    let p2 = cfg_get_or(ctx, "PANEL_PORT", "8891");
    let p2 = if !p2.is_empty() && p2.chars().all(|c| c.is_ascii_digit()) {
        p2
    } else {
        "8891".to_string()
    };
    let _ = port;
    if find_tool("ss").is_some() {
        let (out, _) = run_out("ss", &["-ltn"]);
        out.lines().any(|l| {
            l.split_whitespace()
                .nth(3)
                .map(|f| f.contains(&format!(":{p2}")))
                .unwrap_or(false)
        })
    } else if find_tool("netstat").is_some() {
        let (out, _) = run_out("netstat", &["-ltn"]);
        out.lines().any(|l| {
            l.split_whitespace()
                .nth(3)
                .map(|f| f.contains(&format!(":{p2}")))
                .unwrap_or(false)
        })
    } else {
        let hex = format!(":{:04X}", p2.parse::<i64>().unwrap_or(8891));
        read_lossy(Path::new("/proc/net/tcp")).contains(&hex)
            || read_lossy(Path::new("/proc/net/tcp6")).contains(&hex)
    }
}
fn doctor_text(ctx: &Ctx) -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!("data_dir={}", ctx.data.display()));
    if ctx.data.is_dir() {
        line("data_dir_ok=1".into());
        line(format!("data_dir_perm={}", perm_string(&ctx.data)));
        // [ -w "$DATA" ]：root 恒真；用 mode 位近似（owner 写位或 root）
        let writable = unsafe { crate::sys::getuid() } == 0
            || std::fs::metadata(&ctx.data)
                .map(|m| m.mode() & 0o200 != 0)
                .unwrap_or(false);
        line(format!("data_dir_writable={}", writable as u8));
    } else {
        line("data_dir_ok=0".into());
    }
    line(format!("module_dir={}", ctx.moddir.display()));
    let web = ctx.moddir.join("webroot/index.html");
    if web.is_file() {
        line("webroot_ok=1".into());
        line(format!(
            "webroot_bytes={}",
            std::fs::metadata(&web).map(|m| m.len()).unwrap_or(0)
        ));
        line(format!("webroot_perm={}", perm_string(&web)));
    } else {
        line("webroot_ok=0".into());
        line(format!("webroot_path={}", web.display()));
    }
    let running = is_running(ctx);
    line(
        if running {
            "daemon=running"
        } else {
            "daemon=stopped"
        }
        .into(),
    );
    let (ps_out, _) = run_out("ps", &["-A"]);
    let svc_pid = ps_out
        .lines()
        .find(|l| l.contains("service.sh"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("none")
        .to_string();
    line(format!("service_pid={svc_pid}"));
    let daemon_log = read_lossy(&ctx.data.join("log/daemon.log"));
    let last_exit = daemon_log
        .lines()
        .rev()
        .find(|l| l.contains("daemon exited"))
        .unwrap_or("");
    if !last_exit.is_empty() {
        line(format!("last_exit={last_exit}"));
    } else {
        line("last_exit=(none: daemon.log 里没有退出记录)".into());
    }
    let wd = daemon_log
        .lines()
        .filter(|l| l.contains("watchdog:"))
        .count();
    line(format!("watchdog_restarts={wd}"));
    line(format!("daemon_pid={}", current_pid(ctx)));
    let port = panel_port(ctx);
    line(format!("panel_port={port}"));
    let listening = port_listening(ctx);
    line(format!(
        "port_listening={}",
        if listening { "yes" } else { "no" }
    ));
    // panel_port_owner：netstat 优先于 ss（与 port_listening 相反，照搬）
    let owner = {
        let mut found = String::new();
        for tool in ["netstat", "ss"] {
            if find_tool(tool).is_some() {
                let (o, _) = run_out(tool, &["-ltnp"]);
                for l in o.lines() {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.get(3)
                        .map(|a| a.contains(&format!(":{port}")))
                        .unwrap_or(false)
                    {
                        found = f.last().copied().unwrap_or("").to_string();
                        break;
                    }
                }
                break;
            }
        }
        found
    };
    line(format!("port_owner={owner}"));
    let title = {
        // r206 自研: 本地面板标题走自研 TCP HTTP, 不再 curl。
        let o = {
            use std::io::{Read as _, Write as _};
            let mut text = String::new();
            if let Ok(mut st) = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port.parse::<u16>().unwrap_or(0))),
                std::time::Duration::from_secs(3),
            ) {
                let _ = st.set_read_timeout(Some(std::time::Duration::from_secs(3)));
                let _ = st.set_write_timeout(Some(std::time::Duration::from_secs(3)));
                if st
                    .write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    .is_ok()
                {
                    let mut buf = Vec::new();
                    let _ = st.take(262144).read_to_end(&mut buf);
                    text = String::from_utf8_lossy(&buf).into_owned();
                }
            }
            text
        };
        o.lines()
            .find_map(|l| {
                let a = l.find("<title>")? + "<title>".len();
                let b = l[a..].find("</title>")? + a;
                Some(l[a..b].to_string())
            })
            .unwrap_or_default()
    };
    line(format!("page_title={title}"));
    // shell ${_stderr1:(none)} 实为子串展开，空值仍空（照搬实况）
    let stderr1 = read_lossy(&ctx.data.join("log/daemon.stderr"))
        .lines()
        .next()
        .unwrap_or("")
        .replace('\r', "");
    line(format!("last_stderr={stderr1}"));
    if !running {
        line(format!(
            "listening=skipped(daemon stopped; port_listening={})",
            if listening { "yes" } else { "no" }
        ));
        line(format!(
            "daemon_hint={}/nora-adblockd start",
            ctx.moddir.display()
        ));
    } else if find_tool("ss").is_some() || find_tool("netstat").is_some() {
        let tool = if find_tool("ss").is_some() {
            "ss"
        } else {
            "netstat"
        };
        let (o, _) = run_out(tool, &["-ltn"]);
        let mut addrs = String::new();
        for l in o.lines() {
            if let Some(f) = l.split_whitespace().nth(3) {
                if f.contains(&format!(":{port}")) {
                    addrs.push_str(f);
                    addrs.push(' ');
                }
            }
        }
        line(format!("listening={addrs}"));
    } else {
        line("listening=unknown(no ss/netstat)".into());
    }
    let bv = binary_version(ctx);
    let mv = module_version(ctx);
    if !bv.is_empty() && !mv.is_empty() && bv != mv {
        line(format!(
            "version_alignment=mismatch(binary={bv} module={mv}) 需对齐版本号，否则守护拒绝启动"
        ));
    } else {
        line(format!(
            "version_alignment=ok(binary={} module={})",
            if bv.is_empty() { "?" } else { &bv },
            if mv.is_empty() { "?" } else { &mv }
        ));
    }
    let cr = cfg_get(ctx, "CLOUD_RULES");
    if !cr.is_empty() {
        line(format!("cloud_rules={cr}"));
    } else {
        line("cloud_rules=unset(默认 1=启用)".into());
    }
    let sources = ctx.data.join("lists/rule_sources.txt");
    let seed_sources = ctx.moddir.join("data/lists/rule_sources.txt");
    if !sources.is_file() && seed_sources.is_file() {
        let _ = std::fs::copy(&seed_sources, &sources);
    }
    let count_nonblank = |p: &Path| {
        read_lossy(p)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    };
    if sources.is_file() {
        line(format!("rule_sources={} 行", count_nonblank(&sources)));
    } else if seed_sources.is_file() {
        line(format!(
            "rule_sources={} 行(模块内置)",
            count_nonblank(&seed_sources)
        ));
    } else {
        line("rule_sources=缺失(内置默认源可用)".into());
    }
    line(format!(
        "cloud_lock={}",
        if ctx.data.join("run/.cloud_update.lock").is_dir() {
            "present"
        } else {
            "absent"
        }
    ));
    line(format!(
        "blocklist_bytes={}",
        std::fs::metadata(ctx.listdir.join("blocklist.txt"))
            .map(|m| m.len())
            .unwrap_or(0)
    ));
    line(format!(
        "whitelist_bytes={}",
        std::fs::metadata(ctx.listdir.join("whitelist.txt"))
            .map(|m| m.len())
            .unwrap_or(0)
    ));
    out
}
pub fn doctor_cmd() -> i32 {
    print!("{}", doctor_text(&Ctx::new()));
    0
}

// ---------- clear-*（5196） ----------
fn clear_cloud(ctx: &Ctx) -> i32 {
    let Some(_lock) = DirLock::acquire(ctx.data.join("run/.cloud_update.lock"), 50) else {
        println!("error: cloud update running, try again later");
        return 1;
    };
    for f in [
        "blocklist.txt",
        "whitelist.txt",
        "block_wildcard.txt",
        "allow_wildcard.txt",
    ] {
        // 种子在模块 data/ 时写空占位，否则写注释占位（shell 原样）
        let body: &[u8] = if ctx.moddir.join("data/lists").join(f).is_file() {
            b""
        } else {
            "# 云端管理，由 update-rules 写入，勿手动改\n".as_bytes()
        };
        let tmp = ctx.listdir.join(format!("{f}.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, body).is_ok() {
            let _ = std::fs::rename(&tmp, ctx.listdir.join(f));
        }
        // 保证末尾换行
        let p = ctx.listdir.join(f);
        if let Ok(b) = std::fs::read(&p) {
            if !b.is_empty() && !b.ends_with(b"\n") {
                if let Ok(mut fh) = std::fs::OpenOptions::new().append(true).open(&p) {
                    let _ = fh.write_all(b"\n");
                }
            }
        }
    }
    let _ = std::fs::remove_file(ctx.data.join("run/cloud_status.txt"));
    let _ = std::fs::remove_file(ctx.data.join("run/counts.env"));
    // r105: 所有旧 .bak 一并清理
    for dir in [&ctx.data, &ctx.data.join("lists"), &ctx.data.join("run"), &ctx.data.join("log")] {
     if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let guard_bak = n
                .split(".guard.bak.")
                .nth(1)
                .map(|rest| {
                    rest.chars()
                        .next()
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if n.ends_with(".bak") || guard_bak {
                let _ = std::fs::remove_file(e.path());
            }
        }
     }
    }
    let _ = std::fs::write(ctx.data.join("run/.cloud_cleared"), format!("{}\n", now()));
    for f in [
        ".cloud_fp",
        ".cloud_fp_block.txt",
        ".cloud_fp_block.wild",
        ".cloud_fp_allow.txt",
        ".cloud_fp_allow.wild",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, f));
    }
    let _ = crate::util::write_file_atomic(
        &ctx.data.join("run/rules_sync.state"),
        format!(
            "dirty=0\nreason=cleared\nsynced_at={}\nsynced_block=0\n",
            nora_now()
        )
        .as_bytes(),
    );
    append_daemon_log(
        ctx,
        &format!(
            "{} cloud cleared: lists reset to empty placeholders",
            nora_now()
        ),
    );
    println!("ok");
    0
}
pub fn clear_cloud_cmd() -> i32 {
    clear_cloud(&Ctx::new())
}
pub fn clear_private_dns_cmd() -> i32 {
    let _ = run_out(
        "settings",
        &["put", "global", "private_dns_mode", "opportunistic"],
    );
    let _ = run_out("settings", &["put", "global", "private_dns_specifier", ""]);
    println!("ok");
    0
}
pub fn clear_dns_cache_cmd() -> i32 {
    let ctx = Ctx::new();
    let ndc = find_tool("ndc").or_else(|| find_tool("/system/bin/ndc"));
    let Some(ndc) = ndc else {
        println!("error: ndc not found");
        return 1;
    };
    let ok = std::process::Command::new(&ndc)
        .args(["resolver", "flushdefaultif"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        append_daemon_log(&ctx, &format!("{} dns cache flushed", nora_now()));
        println!("ok");
        0
    } else {
        println!("error: ndc flush failed");
        1
    }
}

/// r219: 面板一键清 AI 自学习。落触发文件, 守护 fast_tick
/// 清内存权重/条目并落盘; 同时删落盘文件兜底 (守护未跑时)。
pub fn learnai_clear_cmd() -> i32 {
    let ctx = Ctx::new();
    let _ = std::fs::write(ctx.data.join("run/learnai.clear"), "1\n");
    let _ = std::fs::remove_file(ctx.data.join("learnai.tsv"));
    let _ = std::fs::remove_file(ctx.data.join("run/learnai.stats"));
    println!("ok");
    0
}

// ---------- config-export / config-import（8441） ----------
const CONFIG_FILES: [&str; 7] = [
    "config",
    "user_whitelist.txt",
    "user_blocklist.txt",
    "doh_hosts.txt",
    "doh_nets.txt",
    "safety_whitelist.txt",
    "app_rules.tsv",
];
/// 导出目录搜索（shell 原样）：diag/config-export 有 DATA 兜底，
/// config-import 没有（最后停在 /data/local/tmp）。
fn download_dir(ctx: &Ctx, data_fallback: bool) -> PathBuf {
    let mut out = PathBuf::from("/sdcard/Download");
    if !out.is_dir() {
        out = PathBuf::from("/storage/emulated/0/Download");
    }
    if !out.is_dir() {
        out = PathBuf::from("/data/local/tmp");
    }
    if data_fallback && !out.is_dir() {
        out = ctx.data.clone();
    }
    out
}
/// 自研打包（archive.rs）：gzip=true 写 .tar.gz，false 写 .tar，
/// 条目 ./ 前缀与旧 `tar -C dir .` 一致。
fn tar_create(tar_path: &Path, dir: &Path, gzip: bool) -> bool {
    crate::archive::create_tar_file(tar_path, dir, gzip).is_ok()
}
fn config_export_in(ctx: &Ctx, out_dir: &Path) -> i32 {
    let (y, mo, d, h, mi, s) = crate::tz::local_parts(now());
    let ts = format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}{s:02}");
    let Some(tmp) = unique_dir(&ctx.data, ".cfgbak") else {
        println!("error: no tmpdir");
        return 1;
    };
    for f in CONFIG_FILES {
        let src = crate::paths::data_path(&ctx.data, f);
        if src.is_file() {
            let _ = std::fs::copy(&src, tmp.join(f));
        }
    }
    let tar_path = out_dir.join(format!("nora-config-{ts}-{}.tar.gz", rand_token()));
    let ok = tar_create(&tar_path, &tmp, true);
    let _ = std::fs::remove_dir_all(&tmp);
    if !ok {
        println!("error: tar failed");
        return 1;
    }
    println!("ok:{}", tar_path.display());
    0
}
pub fn config_export_cmd() -> i32 {
    let ctx = Ctx::new();
    let out = download_dir(&ctx, true);
    config_export_in(&ctx, &out)
}
/// tar 条目白名单校验（解压前）：仅可选 ./ 前缀 + 7 个普通文件名，
/// 拒绝绝对路径/../重复。返回坏条目（shell _imp_bad 原样）。
fn archive_entry_bad(entries: &str) -> Option<String> {
    let mut seen: HashSet<String> = HashSet::new();
    for raw in entries.lines() {
        let e = raw.replace('\r', "");
        if e.is_empty() || e == "./" || e == "." {
            continue;
        }
        if e.starts_with('/') || e.contains("/../") || e.starts_with("../") || e.contains("..\\") {
            return Some(e);
        }
        let en = e.strip_prefix("./").unwrap_or(&e).to_string();
        if !CONFIG_FILES.contains(&en.as_str()) {
            return Some(e);
        }
        if !seen.insert(en) {
            return Some(format!("duplicate {e}"));
        }
    }
    None
}
/// 条目类型校验（旧 tar -tv 首字符校验的自研等价）：链接/设备/
/// fifo 等非普通文件、非目录一律拒绝。
fn archive_type_bad(entries: &[crate::archive::TarEntry]) -> Option<String> {
    for e in entries {
        if !e.is_regular() && !e.is_dir() {
            return Some(format!("non-regular entry: {}", e.name));
        }
    }
    None
}
/// 导入 config 清洗：已知键+值域、重复键末行胜。返回 (clean 行, dropped)
fn clean_config(text: &str) -> (Vec<String>, String) {
    let mut clean: Vec<String> = Vec::new();
    let mut dropped = String::new();
    for raw in text.lines() {
        let line = raw.replace('\r', "");
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else {
            dropped.push_str(&format!(" [{line}]"));
            continue;
        };
        let (k, v) = (&line[..eq], &line[eq + 1..]);
        if cfg_value_ok(k, v) {
            clean.retain(|l| !l.starts_with(&format!("{k}=")));
            clean.push(format!("{k}={v}"));
        } else {
            dropped.push(' ');
            dropped.push_str(k);
        }
    }
    (clean, dropped)
}
fn config_import_in(ctx: &Ctx, args: &[String], out_dir: &Path) -> i32 {
    let src: PathBuf = if let Some(arg) = args.first().filter(|a| !a.is_empty()) {
        if arg.contains("..") {
            println!("error: bad path");
            return 1;
        }
        let prefix = format!("{}/", out_dir.display());
        if !arg.starts_with(&prefix) {
            println!("error: path outside {}", out_dir.display());
            return 1;
        }
        PathBuf::from(arg)
    } else {
        // ls -1t $_out/nora-config-*.tar.gz | head -1（mtime 最新）
        let mut best: Option<(SystemTime, PathBuf)> = None;
        if let Ok(rd) = std::fs::read_dir(out_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with("nora-config-") && n.ends_with(".tar.gz") {
                    if let Ok(m) = e.metadata() {
                        if let Ok(mt) = m.modified() {
                            if best.as_ref().map(|(bt, _)| mt > *bt).unwrap_or(true) {
                                best = Some((mt, e.path()));
                            }
                        }
                    }
                }
            }
        }
        match best {
            Some((_, p)) => p,
            None => {
                println!("error: no backup found in {}", out_dir.display());
                return 1;
            }
        }
    };
    if !src.is_file() {
        println!("error: no backup found in {}", out_dir.display());
        return 1;
    }
    let src_sz = std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
    if src_sz == 0 || src_sz > 2_097_152 {
        println!("error: backup size out of range ({src_sz})");
        return 1;
    }
    let Some(tmp) = unique_dir(&ctx.data, ".cfgimp") else {
        println!("error: no tmpdir");
        return 1;
    };
    let fail = |tmp: &Path, msg: String| -> i32 {
        let _ = std::fs::remove_dir_all(tmp);
        println!("{msg}");
        1
    };
    // 自研列条目+类型校验+解压（archive.rs）：白名单语义与错误
    // 文案口径同旧外部 tar 路径；条目数/解压总量上限在 archive 内。
    let entries = match std::fs::read(&src)
        .map_err(|e| e.to_string())
        .and_then(|raw| crate::archive::list_tar_gz(&raw))
    {
        Ok(entries) => entries,
        Err(_) => return fail(&tmp, "error: cannot list archive".into()),
    };
    let entry_names = entries
        .iter()
        .map(|e| e.name.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if let Some(bad) = archive_entry_bad(&entry_names).or_else(|| archive_type_bad(&entries)) {
        return fail(&tmp, format!("error: archive rejected (bad entry: {bad})"));
    }
    if crate::archive::extract_entries(&entries, &tmp).is_err() {
        return fail(&tmp, "error: extract failed".into());
    }
    for f in CONFIG_FILES {
        let p = tmp.join(f);
        if !p.exists() && std::fs::symlink_metadata(&p).is_err() {
            continue;
        }
        let is_link = std::fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if !p.is_file() || is_link {
            return fail(
                &tmp,
                format!("error: archive rejected ({f} is not a regular file)"),
            );
        }
        let fsz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if fsz > 262_144 {
            return fail(
                &tmp,
                format!("error: archive rejected ({f} too big: {fsz})"),
            );
        }
    }
    // ---- 逐文件校验（全部通过才落盘） ----
    let mut dropped = String::new();
    let mut notes = String::new();
    let mut imp_mode = String::new();
    if tmp.join("config").is_file() {
        let (mut clean, d) = clean_config(&read_lossy(&tmp.join("config")));
        dropped = d;
        if clean.is_empty() {
            return fail(
                &tmp,
                format!("error: import config has no valid keys (dropped:{dropped}), nothing overwritten"),
            );
        }
        let get = |clean: &[String], k: &str| -> String {
            clean
                .iter()
                .find(|l| l.starts_with(&format!("{k}=")))
                .map(|l| l[k.len() + 1..].to_string())
                .unwrap_or_default()
        };
        imp_mode = get(&clean, "IPBLK_MODE");
        if imp_mode.is_empty() {
            imp_mode = get(&clean, "QUIC_MODE");
        }
        if imp_mode.is_empty() {
            imp_mode = get(&clean, "QUIC_FILTER");
        }
        if imp_mode.is_empty() {
            imp_mode = ipblk_mode(ctx);
        }
        // 档位归一：派生键按映射重写，不信导入的派生值
        let (iqm, iqf, iie) = match imp_mode.as_str() {
            "0" => ("0", "0", "0"),
            "2" => ("2", "1", "1"),
            _ => ("1", "1", "0"),
        };
        clean.retain(|l| {
            ![
                "IPBLK_MODE=",
                "QUIC_MODE=",
                "QUIC_FILTER=",
                "IPBLOCK_ENABLE=",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        });
        clean.push(format!("IPBLK_MODE={imp_mode}"));
        clean.push(format!("QUIC_MODE={iqm}"));
        clean.push(format!("QUIC_FILTER={iqf}"));
        clean.push(format!("IPBLOCK_ENABLE={iie}"));
        notes.push_str(&format!(" mode={imp_mode}"));
        // DOT 安全门：预检不过降为 0 并报告
        if clean.iter().any(|l| l == "DOT_FILTER=1") && !dot_precheck(ctx).0 {
            for l in clean.iter_mut() {
                if l == "DOT_FILTER=1" {
                    *l = "DOT_FILTER=0".to_string();
                }
            }
            notes.push_str(" DOT_FILTER=0(dot-precheck failed)");
        }
        let body = clean.join("\n") + "\n";
        if std::fs::write(tmp.join("config"), body).is_err() {
            return fail(
                &tmp,
                "error: import validation failed (config write), nothing overwritten".into(),
            );
        }
    }
    let mut imp_fail = String::new();
    for (file, kind) in [
        ("user_whitelist.txt", "white"),
        ("user_blocklist.txt", "block"),
    ] {
        if imp_fail.is_empty() && tmp.join(file).is_file() {
            match validate_list(kind, &read_lossy(&tmp.join(file))) {
                Some(norm) => {
                    let _ = std::fs::write(tmp.join(file), norm);
                }
                None => imp_fail = format!("{file} invalid"),
            }
        }
    }
    if imp_fail.is_empty() && tmp.join("doh_hosts.txt").is_file() {
        if let Some(e) = doh_hosts_bad(&tmp.join("doh_hosts.txt")) {
            imp_fail = format!("doh_hosts.txt invalid: {e}");
        }
    }
    if imp_fail.is_empty() && tmp.join("doh_nets.txt").is_file() {
        if let Some(e) = doh_nets_bad(&tmp.join("doh_nets.txt")) {
            imp_fail = format!("doh_nets.txt invalid: {e}");
        }
    }
    // DOH_FILTER=1 但导入与现有都没有可用端点表：降为 0 并报告
    if imp_fail.is_empty() && tmp.join("config").is_file() {
        let cfg = read_lossy(&tmp.join("config"));
        if cfg.lines().any(|l| l == "DOH_FILTER=1") {
            let dh_src = if tmp.join("doh_hosts.txt").is_file() {
                tmp.join("doh_hosts.txt")
            } else {
                ctx.data.join("lists/doh_hosts.txt")
            };
            if doh_hosts_bad(&dh_src).is_some() {
                let fixed = cfg
                    .lines()
                    .map(|l| {
                        if l == "DOH_FILTER=1" {
                            "DOH_FILTER=0"
                        } else {
                            l
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                let _ = std::fs::write(tmp.join("config"), fixed);
                notes.push_str(" DOH_FILTER=0(no valid doh_hosts)");
            }
        }
    }
    if imp_fail.is_empty()
        && tmp.join("safety_whitelist.txt").is_file()
        && !safety_ok(&read_lossy(&tmp.join("safety_whitelist.txt")))
    {
        imp_fail = "safety_whitelist.txt invalid".to_string();
    }
    if imp_fail.is_empty()
        && tmp.join("app_rules.tsv").is_file()
        && !app_rules_ok(&read_lossy(&tmp.join("app_rules.tsv")))
    {
        imp_fail = "app_rules.tsv invalid".to_string();
    }
    if !imp_fail.is_empty() {
        return fail(
            &tmp,
            format!("error: import validation failed ({imp_fail}), nothing overwritten"),
        );
    }
    // ---- 落盘（cfg_lock，失败回滚；回滚副本只放临时目录） ----
    let rollback = tmp.join("rollback");
    let _ = std::fs::create_dir_all(&rollback);
    let Some(_lock) = DirLock::acquire(ctx.data.join("run/config.lock"), 100) else {
        return fail(&tmp, "error: config busy".into());
    };
    let mut done: Vec<&str> = Vec::new();
    let mut write_failed = false;
    for f in CONFIG_FILES {
        let src_f = tmp.join(f);
        if !src_f.is_file() {
            continue;
        }
        let dst = crate::paths::data_path(&ctx.data, f);
        if dst.is_file() {
            let _ = std::fs::copy(&dst, rollback.join(f));
        }
        let tmp_dst = dst.with_file_name(format!("{f}.tmp.{}", std::process::id()));
        let ok = std::fs::copy(&src_f, &tmp_dst).is_ok() && std::fs::rename(&tmp_dst, &dst).is_ok();
        if ok {
            done.push(f);
        } else {
            let _ = std::fs::remove_file(&tmp_dst);
            write_failed = true;
            break;
        }
    }
    if write_failed {
        for f in &done {
            let rb = rollback.join(f);
            if rb.is_file() {
                let _ = std::fs::copy(&rb, crate::paths::data_path(&ctx.data, f));
            }
        }
        drop(_lock);
        return fail(&tmp, "error: import write failed, rolled back".into());
    }
    drop(_lock);
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_file(ctx.data.join("run/counts.env"));
    if done.contains(&"config") {
        if !nora_enabled(ctx) {
            // stop_daemon 等价入口 force-stop（不改 ENABLED）
            run_adblock(ctx, &["force-stop"], None);
            notes.push_str(" daemon-stopped(ENABLED=0)");
        } else if !imp_mode.is_empty() {
            if let Ok(m) = imp_mode.parse::<i32>() {
                crate::ipblk::Ctx::with_dirs(ctx.moddir.clone(), ctx.data.clone(), ctx.listdir.clone())
                    .mode_converge(m);
            }
        }
    }
    reload_trigger(ctx);
    if done.contains(&"app_rules.tsv") && nora_enabled(ctx) {
        // ipblk_app_sync + 后台 ensure 对齐 uid 链（iprev-ensure 含 sync）
        crate::ipblk::Ctx::with_dirs(ctx.moddir.clone(), ctx.data.clone(), ctx.listdir.clone())
            .spawn_self_detached(&["iprev-ensure"], &[]);
    }
    let done_s = done.iter().map(|f| format!(" {f}")).collect::<String>();
    println!(
        "ok: restored from {} files:{} dropped_keys:{} notes:{}",
        src.display(),
        done_s,
        if dropped.is_empty() {
            "none".to_string()
        } else {
            dropped
        },
        if notes.is_empty() {
            "none".to_string()
        } else {
            notes
        }
    );
    0
}
pub fn config_import_cmd(args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let out = download_dir(&ctx, false);
    config_import_in(&ctx, args, &out)
}

// ---------- diag-export（4377） ----------
fn tail_bytes(p: &Path, max: usize) -> Vec<u8> {
    let Ok(b) = std::fs::read(p) else {
        return Vec::new();
    };
    b[b.len().saturating_sub(max)..].to_vec()
}
fn head_lines(p: &Path, n: usize) -> String {
    read_lossy(p)
        .lines()
        .take(n)
        .map(|l| format!("{l}\n"))
        .collect()
}
/// watchdog 状态 + daemon.crash.log（旧诊断包缺这两样，崩溃循环看不见）
fn augment_watchdog(ctx: &Ctx, tmp: &Path) {
    let crash = ctx.data.join("log/daemon.crash.log");
    let crash_present = crash.is_file();
    if crash_present {
        let _ = std::fs::write(tmp.join("daemon.crash.log"), tail_bytes(&crash, 100_000));
    }
    let crash1 = ctx.data.join("log/daemon.crash.log.1");
    if crash1.is_file() {
        let _ = std::fs::write(tmp.join("daemon.crash.log.1"), tail_bytes(&crash1, 100_000));
    }
    // r124: 日志轮转/stderr/install.log/bin 清单/.daemon_down 全带,
    // 守护起不来时死因不再被轮转冲掉、执行位问题一眼可见
    for f in ["daemon.log.1", "daemon.log.2", "daemon.log.3", "daemon.stderr", "daemon.stderr.1", "install.log"] {
        let p = crate::paths::data_path(&ctx.data, f);
        if p.is_file() {
            let _ = std::fs::write(tmp.join(f), tail_bytes(&p, 100_000));
        }
    }
    let mut bin_list = String::new();
    for f in ["nora-adblockd", "nora-ipblock", "ipset", "bin/nora-adblockd-arm64", "bin/nora-ipblock-arm64", "bin/ipset-arm64"] {
        let p = ctx.moddir.join(f);
        match std::fs::metadata(&p) {
            Ok(m) => {
                use std::os::unix::fs::PermissionsExt;
                bin_list.push_str(&format!("{} size={} mode={:o}\n", f, m.len(), m.permissions().mode() & 0o777));
            }
            Err(_) => {
                // r136: 根目录缺失但 bin/ 回退可用时如实标注, 不误导
                let alt = format!("bin/{}-arm64", f);
                if !f.contains('/') && ctx.moddir.join(&alt).is_file() {
                    bin_list.push_str(&format!("{} root-missing (bin fallback ok)\n", f));
                } else if f.starts_with("bin/") && ctx.moddir.join(f.trim_start_matches("bin/").trim_end_matches("-arm64")).is_file() {
                    // 安装后 bin/ 已拷到根目录，bin 缺失是正常落位
                    bin_list.push_str(&format!("{} bin-missing (root ok)\n", f));
                } else {
                    bin_list.push_str(&format!("{} MISSING\n", f));
                }
            }
        }
    }
    bin_list.push_str(&format!("installed_vc={}\n", read_lossy(&ctx.data.join("run/.installed-vc")).trim()));
    bin_list.push_str(&format!("daemon_down={}\n", read_lossy(&ctx.data.join("run/.daemon_down")).replace('\n', " | ")));
    let _ = std::fs::write(tmp.join("binaries.txt"), bin_list);
    let backoff_path = ctx.data.join("run/.watchdog_backoff");
    let backoff = read_lossy(&backoff_path).trim().to_string();
    let daemon_log = read_lossy(&ctx.data.join("log/daemon.log"));
    let restarts = daemon_log
        .lines()
        .filter(|l| l.contains("watchdog:"))
        .count();
    let last_wd = daemon_log
        .lines()
        .rev()
        .find(|l| l.contains("watchdog:"))
        .unwrap_or("");
    let last_exit = daemon_log
        .lines()
        .rev()
        .find(|l| l.contains("daemon exited"))
        .unwrap_or("");
    let crash_lines = if crash_present {
        read_lossy(&crash).lines().count()
    } else {
        0
    };
    let crash_last = if crash_present {
        read_lossy(&crash).lines().last().unwrap_or("").to_string()
    } else {
        String::new()
    };
    let (ps_out, _) = run_out("ps", &["-A"]);
    let svc_pid = ps_out
        .lines()
        .find(|l| l.contains("service.sh"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("none");
    let body = format!(
        "watchdog_backoff_present={}\nwatchdog_backoff={}\nwatchdog_restarts={restarts}\nwatchdog_last={last_wd}\nservice_pid={svc_pid}\ndaemon_running={}\ndaemon_pid={}\nlast_exit={last_exit}\ndaemon_crash_log_present={}\ndaemon_crash_log_lines={crash_lines}\ndaemon_crash_log_last={crash_last}\n",
        backoff_path.is_file() as u8,
        backoff,
        is_running(ctx) as u8,
        current_pid(ctx),
        crash_present as u8,
    );
    let _ = std::fs::write(tmp.join("watchdog.txt"), body);
}
/// shell 兜底收集（Rust diag 失败/不可用时）：文件集与 shell 版对齐
/// 到面板/排障实际看的那批，SUMMARY 由 status/self-check 现算。
fn diag_fallback_collect(ctx: &Ctx, tmp: &Path, with_lists: bool) {
    let write = |name: &str, body: &[u8]| {
        let _ = std::fs::write(tmp.join(name), body);
    };
    write(
        "daemon.log.tail",
        &tail_bytes(&ctx.data.join("log/daemon.log"), 200_000),
    );
    write(
        "blocked.log.tail",
        &tail_bytes(&ctx.data.join("log/blocked.log"), 200_000),
    );
    for f in [
        "config",
        "counts.env",
        "rules.env",
        "doh_state.txt",
        "rules.meta",
        "restart.result",
    ] {
        let p = crate::paths::data_path(&ctx.data, f);
        if p.is_file() {
            let _ = std::fs::copy(&p, tmp.join(f));
        }
    }
    write(
        "blocked_stats.head",
        head_lines(&ctx.data.join("run/blocked_stats"), 100).as_bytes(),
    );
    if with_lists {
        write(
            "doh_watch.log.head",
            head_lines(&ctx.data.join("log/doh_watch.log"), 300).as_bytes(),
        );
        for f in [
            "conn.log",
            "block_observe.tsv",
            "user_whitelist.txt",
            "user_blocklist.txt",
        ] {
            let p = crate::paths::data_path(&ctx.data, f);
            if p.is_file() {
                let _ = std::fs::copy(&p, tmp.join(f));
            }
        }
    }
    for (bin, fam) in [("iptables", "v4"), ("ip6tables", "v6")] {
        let mut s = String::new();
        for (label, args) in [
            (
                "# mangle",
                vec!["-w", "5", "-t", "mangle", "-S", "NORA_ADBLOCK"],
            ),
            (
                "# mangle INPUT (r44)",
                vec!["-w", "5", "-t", "mangle", "-S", "NORA_ADBLOCK_IN"],
            ),
            (
                "# filter",
                vec!["-w", "5", "-t", "filter", "-S", "NORA_ADBLOCK_REJ"],
            ),
        ] {
            s.push_str(label);
            s.push('\n');
            s.push_str(&run_out(bin, &args).0);
        }
        write(&format!("iptables.{fam}.txt"), s.as_bytes());
        let mut c = String::new();
        for (label, args) in [
            (
                "# mangle",
                vec!["-w", "5", "-t", "mangle", "-L", "NORA_ADBLOCK", "-v", "-n"],
            ),
            (
                "# filter",
                vec![
                    "-w",
                    "5",
                    "-t",
                    "filter",
                    "-L",
                    "NORA_ADBLOCK_REJ",
                    "-v",
                    "-n",
                ],
            ),
            (
                "# INPUT",
                vec![
                    "-w",
                    "5",
                    "-t",
                    "mangle",
                    "-L",
                    "NORA_ADBLOCK_IN",
                    "-v",
                    "-n",
                ],
            ),
        ] {
            c.push_str(label);
            c.push('\n');
            c.push_str(&run_out(bin, &args).0);
        }
        write(&format!("iptables.counters.{fam}.txt"), c.as_bytes());
    }
    let output_txt = format!(
        "# OUTPUT v4\n{}# OUTPUT v6\n{}",
        run_out("iptables", &["-w", "5", "-S", "OUTPUT"]).0,
        run_out("ip6tables", &["-w", "5", "-S", "OUTPUT"]).0
    );
    write("iptables.output.txt", output_txt.as_bytes());
    if ctx.moddir.join("module.prop").is_file() {
        let _ = std::fs::copy(ctx.moddir.join("module.prop"), tmp.join("module.prop"));
    }
    write("uname.txt", run_out("uname", &["-a"]).0.as_bytes());
    run_adblock(ctx, &["daemon-state"], Some(&tmp.join("daemon-state.txt")));
    run_adblock(ctx, &["dot-source"], Some(&tmp.join("dot-source.txt")));
    let nfq = read_lossy(Path::new("/proc/net/netfilter/nfnetlink_queue"));
    write("nfnetlink_queue.txt", nfq.as_bytes());
    let pid = pidfile_fields(ctx).into_iter().next().unwrap_or_default();
    let mut process = format!(
        "pidfile={}\npid={pid}\n",
        read_lossy(&ctx.data.join("run/daemon.pid")).trim()
    );
    if !pid.is_empty() && Path::new(&format!("/proc/{pid}")).is_dir() {
        process.push_str(&format!(
            "exe={}\ncmdline={}\nstat={}\n",
            std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
                .unwrap_or_default(),
            read_lossy(&PathBuf::from(format!("/proc/{pid}/stat"))).trim()
        ));
    }
    let sha = crate::archive::sha256_file_hex(&ctx.bin()).unwrap_or_default();
    process.push_str(&format!("binary_sha256={sha}\n"));
    write("process.txt", process.as_bytes());
    // env/cloud/dirs/net
    let mut env_txt = format!(
        "date={} uptime={}\nPATH={}\n",
        nora_now(),
        read_lossy(Path::new("/proc/uptime"))
            .split_whitespace()
            .next()
            .unwrap_or(""),
        std::env::var("PATH").unwrap_or_default()
    );
    // 打包/sha256 自研全 Rust，不再需要外部 tar/gzip/sha256sum/
    // curl/wget；只探测仍要读系统状态的 iptables/ip/ipset。
    env_txt.push_str("archive=self-rust (ustar tar+gzip+sha256 built-in)\n");
    for tool in ["iptables", "ip6tables", "ip", "ipset"] {
        env_txt.push_str(&format!(
            "{tool}={}\n",
            find_tool(tool)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "MISSING".into())
        ));
    }
    env_txt.push_str(&format!("daemon_version={}\n", binary_version(ctx)));
    for prop in [
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.product.model",
        "ro.build.fingerprint",
    ] {
        env_txt.push_str(&format!(
            "{prop}={}\n",
            run_out("getprop", &[prop]).0.trim()
        ));
    }
    write("env.txt", env_txt.as_bytes());
    let mut cloud_txt = String::new();
    for f in [
        "cloud_status.txt",
        "cloud_progress.txt",
        "rules_sync.state",
        "rule_sources.txt",
        ".src_last_ok",
        "ipblock.state",
        "ipblock.apply",
        "ipblock.backend",
        "boxproxy.state",
        "src_probe_ms_direct.cache",
        "src_probe_ms_proxy.cache",
    ] {
        cloud_txt.push_str(&format!("== {f}\n{}\n", head_lines(&crate::paths::data_path(&ctx.data, f), 200)));
    }
    write("cloud.txt", cloud_txt.as_bytes());
    let mut dirs_txt = String::new();
    for d in [
        ctx.moddir.clone(),
        ctx.data.clone(),
        ctx.data.join("lists"),
        ctx.data.join("run"),
        ctx.data.join("log"),
        PathBuf::from("/data/adb/modules"),
        PathBuf::from("/data/adb/modules_update"),
        PathBuf::from("/data/adb/modules_update/nora_adblock"),
        PathBuf::from("/data/adb/post-fs-data.d"),
        PathBuf::from("/data/adb/service.d"),
    ] {
        dirs_txt.push_str(&format!("== {}\n", d.display()));
        if let Ok(rd) = std::fs::read_dir(&d) {
            let mut rows: Vec<String> = rd
                .flatten()
                .map(|e| {
                    format!(
                        "{} {}",
                        e.metadata().map(|m| m.len()).unwrap_or(0),
                        e.file_name().to_string_lossy()
                    )
                })
                .collect();
            rows.sort();
            for r in rows {
                dirs_txt.push_str(&r);
                dirs_txt.push('\n');
            }
        }
    }
    write("dirs.txt", dirs_txt.as_bytes());
    let mut net_txt = format!(
        "private_dns_mode={}\nprivate_dns_specifier={}\n",
        settings_get("private_dns_mode"),
        settings_get("private_dns_specifier")
    );
    for key in [
        "captive_portal_mode",
        "captive_portal_use_https",
        "captive_portal_detection_enabled",
        "captive_portal_server",
        "captive_portal_http_url",
        "captive_portal_https_url",
        "captive_portal_fallback_url",
        "captive_portal_other_fallback_urls",
    ] {
        net_txt.push_str(&format!("{key}={}\n", settings_get(key)));
    }
    net_txt.push_str(&format!(
        "== ip addr\n{}== ip route\n{}== ip -6 route\n{}",
        run_out("ip", &["addr"])
            .0
            .lines()
            .take(60)
            .collect::<Vec<_>>()
            .join("\n"),
        run_out("ip", &["route"]).0,
        run_out("ip", &["-6", "route"]).0
    ));
    write("net.txt", net_txt.as_bytes());
    for l in [
        "panel.log",
        "panel_perf.log",
        "ipblock.log",
        "update-rules.log",
        "install.log",
        "daemon.stderr",
        "migrate.log",
        "conn.log",
    ] {
        let p = crate::paths::data_path(&ctx.data, l);
        if p.is_file() {
            write(&format!("{l}.tail"), &tail_bytes(&p, 100_000));
        }
    }
    if ctx.data.join("run/hour_stats.tsv").is_file() {
        let _ = std::fs::copy(ctx.data.join("run/hour_stats.tsv"), tmp.join("hour_stats.tsv"));
    }
    // errors.txt + SUMMARY.txt（由 status/self-check 现算，口径同 shell 摘要）
    let status = read_lossy(&tmp.join("status.txt"));
    let self_check = read_lossy(&tmp.join("self-check.txt"));
    let err_count = |name: &str| -> usize {
        read_lossy(&tmp.join(name))
            .lines()
            .filter(|l| {
                let low = l.to_ascii_lowercase();
                (low.contains("error")
                    || low.contains("fail")
                    || low.contains("panic")
                    || low.contains("fatal"))
                    && !low.contains("fail=0")
                    && !low.contains("failed=0")
                    && !low.contains("sources_fail=0")
            })
            .count()
    };
    let mut errors = String::new();
    for l in [
        "daemon.log.tail",
        "daemon.stderr.tail",
        "panel.log.tail",
        "ipblock.log.tail",
        "update-rules.log.tail",
        "install.log.tail",
    ] {
        if tmp.join(l).is_file() {
            errors.push_str(&format!("== {l} errors={}\n", err_count(l)));
        }
    }
    write("errors.txt", errors.as_bytes());
    let checks: Vec<&str> = self_check
        .lines()
        .filter(|l| l.starts_with("check_"))
        .collect();
    let summary = format!(
        "nora-adblockd 诊断摘要 {}（shell fallback）\n版本 module={} running={} daemon_pid={}\n守护 running={} rules={} cloud_status={}\n自检 {}\n",
        nora_now(),
        kv_first(&status, "module_version"),
        kv_first(&status, "running_version"),
        kv_first(&status, "daemon_pid"),
        kv_first(&status, "running"),
        kv_first(&status, "rules"),
        kv_first(&status, "cloud_status"),
        checks.join(" ")
    );
    write("SUMMARY.txt", summary.as_bytes());
}
fn diag_export_in(ctx: &Ctx, args: &[String], out_dir: &Path) -> i32 {
    let with_lists = matches!(
        args.first().map(|s| s.as_str()),
        Some("--with-lists") | Some("--with-logs")
    );
    let (y, mo, d, h, mi, _) = crate::tz::local_parts(now());
    let ts = format!("{y:04}{mo:02}{d:02}-{h:02}{mi:02}");
    let _ = std::fs::create_dir_all(out_dir);
    let Some(tmp) = unique_dir(&ctx.data, ".diag") else {
        println!("error: no tmpdir");
        return 1;
    };
    // Rust diag 为主路：spawn 自身 diag 子命令（stdout 丢弃、stderr 进
    // daemon.log，同 shell 重定向）；失败走 shell 兜底收集。
    let exe = crate::util::self_exe_string(&(ctx.bin()));
    let stderr_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ctx.data.join("log/daemon.log"))
        .ok();
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("diag").arg("--out").arg(&tmp);
    if with_lists {
        cmd.arg("--with-lists");
    }
    cmd.env("NORA_MODDIR", &ctx.moddir)
        .env("NORA_DATA_DIR", &ctx.data)
        .env("NORA_ADBLOCK_DIR", &ctx.data)
        .env("NORA_LIST_DIR", &ctx.listdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(match stderr_file {
            Some(f) => f.into(),
            None => std::process::Stdio::null(),
        });
    let diag_ok = cmd.status().map(|s| s.success()).unwrap_or(false)
        && std::fs::metadata(tmp.join("SUMMARY.txt"))
            .map(|m| m.len() > 0)
            .unwrap_or(false);
    if diag_ok {
        run_adblock(ctx, &["status"], Some(&tmp.join("status.txt")));
        let _ = std::fs::write(tmp.join("self-check.txt"), self_check_text(ctx));
    } else {
        append_daemon_log(
            ctx,
            &format!(
                "{} diag-export: rust diag failed, shell fallback",
                nora_now()
            ),
        );
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::create_dir_all(&tmp);
        run_adblock(ctx, &["status"], Some(&tmp.join("status.txt")));
        let _ = std::fs::write(tmp.join("self-check.txt"), self_check_text(ctx));
        diag_fallback_collect(ctx, &tmp, with_lists);
    }
    augment_watchdog(ctx, &tmp);
    // 同分钟重名加序号防覆盖（.tar.gz 与 .tar 都查）
    let mut tar_path = out_dir.join(format!("nora-diag-{ts}.tar.gz"));
    let mut seq = 2;
    while tar_path.exists() || tar_path.with_extension("").exists() {
        tar_path = out_dir.join(format!("nora-diag-{ts}-{seq}.tar.gz"));
        seq += 1;
    }
    if !tar_create(&tar_path, &tmp, true) {
        tar_path = tar_path.with_extension("");
        if !tar_create(&tar_path, &tmp, false) {
            let _ = std::fs::remove_dir_all(&tmp);
            println!("error: tar failed");
            return 1;
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    let sha = crate::archive::sha256_file_hex(&tar_path).unwrap_or_default();
    println!("ok:{} sha256:{sha}", tar_path.display());
    0
}
pub fn diag_export_cmd(args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let out = download_dir(&ctx, true);
    diag_export_in(&ctx, args, &out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_ctx(tag: &str) -> (Ctx, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "nora-batch2-{tag}-{}-{}",
            std::process::id(),
            crate::sys::now_unix_ms()
        ));
        let moddir = root.join("mod");
        let data = moddir.join("data");
        crate::paths::ensure_layout(&data);
        (
            Ctx {
                moddir: moddir.clone(),
                listdir: data.join("lists"),
                data,
            },
            root,
        )
    }

    #[test]
    fn power_mw_units_and_sign() {
        // 500mA × 4V = 2000mW；负电流（放电符号）取绝对值。
        assert_eq!(super::power_mw(500_000, 4_000_000), Some(2000));
        assert_eq!(super::power_mw(-500_000, 4_000_000), Some(2000));
        assert_eq!(super::power_mw(0, 4_000_000), None);
        assert_eq!(super::power_mw(500_000, 0), None);
    }

    #[test]
    fn cfg_value_ok_known_keys_and_domains() {
        // 已知键全覆盖抽查 + 未知键拒绝
        for (k, v) in [
            ("ENABLED", "1"),
            ("DOT_FILTER", "0"),
            ("IPBLK_MODE", "2"),
            ("QUIC_MODE", "0"),
            ("THEME_MODE", "oled"),
            ("PANEL_BG", "aurora"),
            ("PANEL_BG_OPACITY", "100"),
            ("PANEL_BG_BLUR", "0"),
            ("PANEL_ACCENT", "a1B2c3"),
            ("CLOUD_SOURCE", "auto"),
            ("CLOUD_SOURCE", "relay-1"),
            ("NIGHT_START", "23:00"),
            ("NIGHT_END", "07:00"),
            ("NIGHT_SAVED_MODE", ""),
            ("QUIC_EXEMPT_PACKAGES", ""),
            ("PROXY_PACKAGES", "com.boxproxy.box"),
            ("PROXY_UIDS", "0,10381"),
            ("PROXY_MARKS", "16777216,33554432"),
            ("IPBLK_CHAIN4", "NORA_AD_IP"),
            ("IPBLOCK_UPSTREAM", "223.5.5.5"),
            ("BLOCK_OBSERVE_KEEP", "90"),
            ("IPBLK_MAX", "0"),
            ("IPBLK_MAX", "8192"),
            ("TEMP_ALLOW_MIN", "1440"),
            ("CONN_LOG_KEEP", "60"),
            ("CONN_LOG_MAX", "2000"),
            ("CLOUD_INTERVAL_HOURS", "720"),
            ("PANEL_PORT", "8891"),
            ("RULE_DROP_GUARD_PCT", "30"),
            ("IPBLOCK_TTL_MAX", "604800"),
            ("IPBLOCK_BUDGET_S", "600"),
            ("IPBLOCK_CONCURRENCY", "256"),
            ("CLOUD_LOCK_STALE_S", "3600"),
            ("QUICD_QUEUE", "65535"),
            ("MONET", "1"),
        ] {
            assert!(cfg_value_ok(k, v), "{k}={v} 应通过");
        }
        for (k, v) in [
            ("ENABLED", "2"),
            ("ENABLED", ""),
            ("IPBLK_MODE", "3"),
            ("THEME_MODE", "pink"),
            ("PANEL_BG_OPACITY", "101"),
            ("PANEL_BG_OPACITY", "0100"),
            ("PANEL_ACCENT", "12345"),
            ("PANEL_ACCENT", "12345g"),
            ("CLOUD_SOURCE", ""),
            ("CLOUD_SOURCE", "a/b"),
            ("NIGHT_START", "24:00"),
            ("NIGHT_START", "7:00"),
            ("NIGHT_SAVED_MODE", "0"),
            ("PROXY_UIDS", ""),
            ("PROXY_UIDS", "0,,1"),
            ("PROXY_PACKAGES", ",com.a"),
            ("IPBLK_CHAIN4", "NORA_"),
            ("IPBLK_CHAIN4", "nora_ad_ip"),
            ("IPBLK_CHAIN4", "OTHER_CHAIN"),
            ("IPBLOCK_UPSTREAM", "localhost"),
            ("IPBLOCK_UPSTREAM", ".a.com"),
            ("BLOCK_OBSERVE_KEEP", "0"),
            ("IPBLK_MAX", "31"),
            ("CONN_LOG_KEEP", "59"),
            ("PANEL_PORT", "80"),
            ("QUICD_QUEUE", "65536"),
            ("TEMP_ALLOW_MIN", "-1"),
            ("UNKNOWN_KEY", "1"),
            ("PATH", "/tmp"),
            ("ENABLED ", "1"),
        ] {
            assert!(!cfg_value_ok(k, v), "{k}={v} 应拒绝");
        }
        // 已知键表每个键至少有一个合法值能过（防漏 arm 落 _ => false）
        for k in [
            "DNS_FILTER",
            "DNS_CAPTURE_ROOT",
            "SNI_FILTER",
            "QUIC_FILTER",
            "LOGGING",
            "CLOUD_RULES",
            "CLOUD_AUTO",
            "LIQUID_GLASS",
            "BLUR",
            "DOH_FILTER",
            "DOH_WATCH",
            "SNI_REASM",
            "BLOCK_OBSERVE",
            "BLOCK_OBSERVE_UID",
            "CONN_LOG",
            "IPBLOCK_ENABLE",
            "IPBLK_NET_BYPASS",
            "IPBLOCK_NEG_SEED",
            "IPBLOCK_DOH",
            "NIGHT_IP_OFF",
            "PRIVATE_DNS_AUTO",
            "WIFI_CAPTIVE_FIX",
            "LEARN_AI",
            "IPBLOCK_NEG_FORCE",
            "QUIC_INITIAL_KEEP",
            "REQUIRE_EXACT_SYNC",
            "RULE_DROP_GUARD",
        ] {
            assert!(cfg_value_ok(k, "1"), "{k} 布尔键应通过");
        }
    }

    #[test]
    fn archive_entry_whitelist() {
        assert!(archive_entry_bad("./\n./config\n./user_whitelist.txt\n").is_none());
        assert!(archive_entry_bad("config\napp_rules.tsv\n").is_none());
        assert_eq!(archive_entry_bad("../evil\n").as_deref(), Some("../evil"));
        assert_eq!(
            archive_entry_bad("/etc/passwd\n").as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(
            archive_entry_bad("./sub/config\n").as_deref(),
            Some("./sub/config")
        );
        assert_eq!(
            archive_entry_bad("config\n./config\n").as_deref(),
            Some("duplicate ./config")
        );
        assert_eq!(
            archive_entry_bad("daemon.log\n").as_deref(),
            Some("daemon.log")
        );
        let mk = |name: &str, typeflag: u8| crate::archive::TarEntry {
            name: name.into(),
            typeflag,
            mode: 0o644,
            size: 0,
            linkname: String::new(),
            data: Vec::new(),
        };
        assert!(archive_type_bad(&[mk("./config", b'0'), mk("./", b'5')]).is_none());
        assert!(archive_type_bad(&[mk("./config", b'2')]).is_some());
        assert!(archive_type_bad(&[mk("./config", b'1')]).is_some());
        assert!(archive_type_bad(&[mk("./config", b'3')]).is_some());
    }

    #[test]
    fn list_and_doh_validation() {
        assert_eq!(
            validate_list(
                "white",
                "@@||Ads.Example.COM^\n# c\n0.0.0.0 tracker.example.net\n"
            )
            .unwrap(),
            "ads.example.com\ntracker.example.net\n"
        );
        assert!(validate_list("block", "@@||ads.example.com^\n").is_none());
        assert!(validate_list("white", "not a domain line\n").is_none());
        assert!(validate_list("white", "-bad.example.com\n").is_none());
        let (ctx, root) = temp_ctx("doh");
        let hosts = ctx.data.join("lists/doh_hosts.txt");
        std::fs::write(&hosts, "dns.google\n").unwrap();
        assert!(doh_hosts_bad(&hosts).is_none());
        std::fs::write(&hosts, "DNS.GOOGLE\n").unwrap();
        assert!(doh_hosts_bad(&hosts).unwrap().starts_with("bad host line:"));
        std::fs::write(&hosts, "x.alipay.com\n").unwrap();
        assert!(doh_hosts_bad(&hosts).unwrap().contains("支付/OTA"));
        std::fs::write(&hosts, "").unwrap();
        assert_eq!(doh_hosts_bad(&hosts).as_deref(), Some("doh_hosts 为空"));
        let nets = ctx.data.join("lists/doh_nets.txt");
        std::fs::write(&nets, "4 8.8.8.0/24\n6 2001:4860:4860::/64\n").unwrap();
        assert!(doh_nets_bad(&nets).is_none());
        std::fs::write(&nets, "4 0.0.0.0/0\n").unwrap();
        assert!(doh_nets_bad(&nets).is_some());
        std::fs::write(&nets, "6 ::/0\n").unwrap();
        assert!(doh_nets_bad(&nets).is_some());
        std::fs::write(&nets, "4 08.8.8.0/24\n").unwrap();
        assert!(doh_nets_bad(&nets).is_some());
        assert!(safety_ok("*.example.com\napi*.example.net\n# c\n"));
        assert!(!safety_ok("*.*\n"));
        assert!(!safety_ok("bad_domain!.com\n"));
        assert!(app_rules_ok("com.example.app\t10123\tallow\n# c\n"));
        assert!(!app_rules_ok("com.example.app\t999\tallow\n"));
        assert!(!app_rules_ok("com.example.app 10123 allow extra\n"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_config_drops_unknown_and_last_wins() {
        let (clean, dropped) = clean_config(
            "# c\nENABLED=1\nEVIL=1\nIPBLK_MODE=1\nIPBLK_MODE=2\nnoequals\nDOT_FILTER=9\n",
        );
        assert_eq!(
            clean,
            vec!["ENABLED=1".to_string(), "IPBLK_MODE=2".to_string()]
        );
        assert_eq!(dropped, " EVIL [noequals] DOT_FILTER");
    }

    #[test]
    fn self_check_no_panel_accent_missing() {
        let (ctx, root) = temp_ctx("selfcheck");
        std::fs::write(
            ctx.data.join("config"),
            "DOT_FILTER=0\nDOH_FILTER=0\nDOH_WATCH=1\nSNI_REASM=1\nQUIC_MODE=1\nQUIC_FILTER=1\nQUIC_EXEMPT_PACKAGES=\nPANEL_BG_BLUR=0\n",
        )
        .unwrap();
        let out = self_check_text(&ctx);
        assert!(out.contains("check_config=ok"), "{out}");
        assert!(!out.contains("PANEL_ACCENT"), "{out}");
        assert!(out.contains("check_version=skip"));
        assert!(out.contains("check_cloud=skip"));
        // r169 新增六项恒输出（面板按 key 解析，缺 key 即漏报面）
        for k in [
            "check_daemon=",
            "reason_daemon=",
            "check_chains=",
            "reason_chains=",
            "check_bypass=",
            "reason_bypass=",
            "check_ipblk=",
            "reason_ipblk=",
            "check_captive=",
            "reason_captive=",
            "check_box=",
            "reason_box=",
        ] {
            assert!(out.contains(k), "缺 {k}: {out}");
        }
        // diag1511 形态：档位2 清单 1009 塌陷 + last_refresh 全败
        // （restore 已把 queried 刷 0）-> check_ipblk=warn 不许 ok；
        // cloud ok 但 last_success_ts 陈旧 -> warn。
        std::fs::write(
            ctx.data.join("config"),
            "ENABLED=1\nIPBLK_MODE=2\nDOT_FILTER=0\nDOH_FILTER=0\nDOH_WATCH=1\nSNI_REASM=1\nQUIC_MODE=1\nQUIC_FILTER=1\nQUIC_EXEMPT_PACKAGES=\nPANEL_BG_BLUR=0\n",
        )
        .unwrap();
        let list: String = (0..1009).map(|i| format!("203.0.113.{}\n", i % 250 + 1)).collect();
        std::fs::write(ctx.data.join("run/ipblock.list"), list).unwrap();
        std::fs::write(
            ctx.data.join("run/ipblock.state"),
            "kind=restore\nqueried=0\nquery_fail=0\nnote=ok\nlast_refresh_queried=447\nlast_refresh_query_fail=447\nlast_refresh_note=dns_egress_dead_abort\nlast_refresh_epoch=1766000000\n",
        )
        .unwrap();
        std::fs::write(ctx.data.join("run/ipblk.apply"), "applied_total=1009\n").unwrap();
        std::fs::write(
            ctx.data.join("run/cloud_status.txt"),
            format!("status=ok\nlast_success_ts={}\n", now() - 31 * 3600),
        )
        .unwrap();
        let out = self_check_text(&ctx);
        assert!(out.contains("check_ipblk=warn"), "{out}");
        assert!(out.contains("塌陷"), "{out}");
        assert!(out.contains("check_cloud=warn"), "{out}");
        assert!(out.contains("陈旧"), "{out}");
        // 总开关关：新六项 + queues 全 skip，不误报
        std::fs::write(ctx.data.join("config"), "ENABLED=0\nIPBLK_MODE=2\n").unwrap();
        let out = self_check_text(&ctx);
        for k in [
            "check_daemon=skip",
            "check_chains=skip",
            "check_bypass=skip",
            "check_ipblk=skip",
            "check_captive=skip",
            "check_box=skip",
            "check_queues=skip",
        ] {
            assert!(out.contains(k), "缺 {k}: {out}");
        }
        // 缺一个真键仍报 warn 且不带 PANEL_ACCENT
        std::fs::write(ctx.data.join("config"), "DOT_FILTER=0\n").unwrap();
        let out = self_check_text(&ctx);
        assert!(out.contains("check_config=warn"), "{out}");
        assert!(out.contains("config_missing= DOH_FILTER"), "{out}");
        assert!(!out.contains("PANEL_ACCENT"), "{out}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clear_cloud_resets_lists_and_marks() {
        let (ctx, root) = temp_ctx("clearcloud");
        std::fs::write(ctx.data.join("lists/blocklist.txt"), "ads.example.com\n").unwrap();
        std::fs::write(ctx.data.join("run/cloud_status.txt"), "status=ok\n").unwrap();
        std::fs::write(ctx.data.join("run/counts.env"), "block=1\n").unwrap();
        std::fs::write(ctx.data.join("run/config.bak"), "x").unwrap();
        assert_eq!(clear_cloud(&ctx), 0);
        // 种子文件不存在（moddir/data 即 data 本身，无 blocklist 种子区分：
        // ctx.moddir/data/blocklist.txt 存在 => 空占位）
        assert_eq!(read_lossy(&ctx.data.join("lists/blocklist.txt")), "");
        assert!(!ctx.data.join("run/cloud_status.txt").exists());
        assert!(!ctx.data.join("run/counts.env").exists());
        assert!(!ctx.data.join("run/config.bak").exists());
        assert!(ctx.data.join("run/.cloud_cleared").is_file());
        assert!(read_lossy(&ctx.data.join("run/rules_sync.state")).contains("reason=cleared"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_export_import_roundtrip_and_rejects() {
        let (ctx, root) = temp_ctx("cfgio");
        let out_dir = root.join("Download");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(
            ctx.data.join("config"),
            "ENABLED=1\nIPBLK_MODE=2\nEVIL_KEY=1\n",
        )
        .unwrap();
        std::fs::write(ctx.data.join("lists/user_whitelist.txt"), "example.com\n").unwrap();
        assert_eq!(config_export_in(&ctx, &out_dir), 0);
        let tar = std::fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .next()
            .unwrap()
            .path();
        // 改掉现值后导入恢复；EVIL_KEY 被丢、档位派生键补齐
        std::fs::write(ctx.data.join("config"), "ENABLED=1\nIPBLK_MODE=1\n").unwrap();
        std::fs::write(ctx.data.join("lists/user_whitelist.txt"), "other.example.net\n").unwrap();
        let args = vec![tar.to_string_lossy().into_owned()];
        assert_eq!(config_import_in(&ctx, &args, &out_dir), 0);
        let cfg = read_lossy(&ctx.data.join("config"));
        assert!(cfg.contains("IPBLK_MODE=2"), "{cfg}");
        assert!(cfg.contains("QUIC_MODE=2"), "{cfg}");
        assert!(cfg.contains("IPBLOCK_ENABLE=1"), "{cfg}");
        assert!(!cfg.contains("EVIL_KEY"), "{cfg}");
        assert_eq!(
            read_lossy(&ctx.data.join("lists/user_whitelist.txt")),
            "example.com\n"
        );
        // 路径越界 / .. 拒绝
        assert_eq!(
            config_import_in(&ctx, &vec!["/etc/nora-config-x.tar.gz".into()], &out_dir),
            1
        );
        assert_eq!(
            config_import_in(
                &ctx,
                &vec![format!("{}/../x.tar.gz", out_dir.display())],
                &out_dir
            ),
            1
        );
        // 含链接条目的包拒绝且不覆盖
        let stage = root.join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", stage.join("config")).unwrap();
        let bad_tar = out_dir.join("nora-config-bad.tar.gz");
        assert!(tar_create(&bad_tar, &stage, true));
        let before = read_lossy(&ctx.data.join("config"));
        assert_eq!(
            config_import_in(
                &ctx,
                &vec![bad_tar.to_string_lossy().into_owned()],
                &out_dir
            ),
            1
        );
        assert_eq!(read_lossy(&ctx.data.join("config")), before);
        // 超大包拒绝
        let big = out_dir.join("nora-config-big.tar.gz");
        std::fs::write(&big, vec![0u8; 2_097_153]).unwrap();
        assert_eq!(
            config_import_in(&ctx, &vec![big.to_string_lossy().into_owned()], &out_dir),
            1
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn diag_export_includes_crash_and_watchdog() {
        let (ctx, root) = temp_ctx("diag");
        let out_dir = root.join("Download");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(
            ctx.data.join("log/daemon.crash.log"),
            "2026-12-17 exit rc=137 signal=9 uptime=3s wrapper=1\n",
        )
        .unwrap();
        std::fs::write(ctx.data.join("run/.watchdog_backoff"), "2\n").unwrap();
        std::fs::write(
            ctx.data.join("log/daemon.log"),
            "x watchdog: daemon really down (restart #2)\n",
        )
        .unwrap();
        std::fs::write(ctx.data.join("config"), "ENABLED=1\n").unwrap();
        // 测试二进制无 diag 子命令，走兜底收集；包仍须含 crash/watchdog
        assert_eq!(diag_export_in(&ctx, &[], &out_dir), 0);
        let tar = std::fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.to_string_lossy().contains("nora-diag-"))
            .expect("diag tar");
        let (listing, ok) = run_out("tar", &["-tzf", &tar.to_string_lossy()]);
        assert!(ok, "{listing}");
        for name in [
            "daemon.crash.log",
            "watchdog.txt",
            "self-check.txt",
            "status.txt",
            "SUMMARY.txt",
        ] {
            assert!(listing.contains(name), "缺 {name}: {listing}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn doctor_text_shape() {
        let (ctx, root) = temp_ctx("doctor");
        let out = doctor_text(&ctx);
        for key in [
            "data_dir=",
            "data_dir_ok=1",
            "module_dir=",
            "webroot_ok=0",
            "daemon=stopped",
            "service_pid=",
            "watchdog_restarts=0",
            "panel_port=",
            "port_listening=",
            "version_alignment=",
            "cloud_lock=absent",
            "blocklist_bytes=0",
        ] {
            assert!(out.contains(key), "缺 {key}: {out}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
