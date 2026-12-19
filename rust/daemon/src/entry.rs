//! 入口逻辑收尾：daemon-run.sh（245 行）与 emulated-soft-reboot.sh
//! 等价迁 Rust 子命令，调用方改 self-exec 后入口脚本只剩薄壳。
//!
//! daemon-run [BIN] [LOG] [ERR]：守护退出记录 wrapper。单飞锁
//! .daemon-run.lock/owner "<pid> <epoch>"、daemon-run.pid、stderr
//! 两轮轮转（.1/.2）、信号转发（TERM/INT/HUP/USR1/USR2，TERM/INT
//! 10 秒后验 cmdline 强杀）、退出行 rc/signal/uptime、stderr 本轮
//! 最后 20 行回灌 daemon.log、daemon.log >=4MiB copytruncate 轮转、
//! daemon.crash.log（64KiB 轮转）、退出码透传，全部与 shell 版同
//! 口径。shell 版入口 trampoline（--detach 原地 exec）在这里改为
//! 进程内 setsid + 0/1/2=/dev/null + 关全部非 CLOEXEC 继承 fd
//! （含管理器管道 fd>=10），pid 不变、锁 owner 不受影响。
//!
//! emulated-soft-reboot [MODDIR]：KernelSU 软重启清理。先停看护
//! （验 .service.lock/owner cmdline：旧 shell service.sh 与 Rust
//! `nora-adblockd watchdog` 都认——旧 shell 版只认 service.sh，
//! Rust 看护杀不掉是本次修的 bug），再经 --detach 有界 4 秒跑
//! 本二进制 force-stop（旧版跑 adblock.sh force-stop），最后清
//! 面板缓存与 .maintain-stop，恒 exit 0、不改 ENABLED。
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

const SIG_HUP: i32 = 1;
const SIG_INT: i32 = 2;
const SIG_USR1: i32 = 10;
const SIG_USR2: i32 = 12;
const SIG_TERM: i32 = 15;
const SIG_KILL: i32 = 9;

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
fn epoch() -> i64 {
    crate::sys::now_unix()
}
fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    let r = unsafe { crate::sys::kill(pid as i32, 0) };
    r == 0 || crate::sys::errno() == crate::sys::EPERM
}
/// nora_now：年份 <2024（开机时钟未就绪）写 clock-not-ready(+开机秒)。
fn now_stamp() -> String {
    let e = epoch();
    let (y, ..) = crate::tz::local_parts(e);
    if y < 2024 {
        format!("clock-not-ready(+{}s)", crate::sys::uptime_secs())
    } else {
        crate::tz::format_local(e)
    }
}
fn append_line(p: &Path, line: &str) {
    if let Some(d) = p.parent() {
        if !d.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(d);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(p) {
        let _ = f.write_all(line.as_bytes());
        if !line.ends_with('\n') {
            let _ = f.write_all(b"\n");
        }
    }
}
fn is_exec(p: &Path) -> bool {
    std::fs::metadata(p)
        .map(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
/// r124 chmod 自愈：bin 执行位丢失先补 755 再判可执行。
fn heal_exec(p: &Path) -> bool {
    if p.is_file() && !is_exec(p) {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
    }
    is_exec(p)
}

// ================= daemon-run =================

/// daemon-run.sh 的 TZ POSIX 偏移映射（toybox date 解析不了 zone
/// 名）；空 zone 按 Asia/Shanghai 口径，未映射的 zone 名原样透传。
fn daemon_run_tz(zone: &str) -> String {
    let mapped = match zone {
        "Asia/Shanghai" | "Asia/Chongqing" | "Asia/Harbin" | "Asia/Urumqi" | "Asia/Taipei"
        | "Asia/Hong_Kong" | "Asia/Macau" | "Asia/Singapore" | "Asia/Kuala_Lumpur"
        | "Asia/Manila" | "Asia/Brunei" | "Asia/Makassar" | "Australia/Perth" | "" => "CST-8",
        "Asia/Tokyo" | "Asia/Seoul" | "Asia/Pyongyang" | "Asia/Dili" | "Asia/Jayapura" => "JST-9",
        "Asia/Bangkok" | "Asia/Jakarta" | "Asia/Ho_Chi_Minh" | "Asia/Saigon"
        | "Asia/Phnom_Penh" | "Asia/Vientiane" => "ICT-7",
        "Asia/Kolkata" | "Asia/Calcutta" | "Asia/Colombo" => "IST-5:30",
        "Asia/Dhaka" => "BST-6",
        "Asia/Karachi" => "PKT-5",
        "Asia/Dubai" => "GST-4",
        "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" => "UTC0",
        other => other,
    };
    mapped.to_string()
}

struct DaemonRunArgs {
    bin: String,
    log: PathBuf,
    err: PathBuf,
    /// NORA_ADBLOCK_DIR 导出值（shell：${NORA_DATA_DIR:-默认 data}，
    /// 不从 LOG 路径派生）。
    data_env: PathBuf,
}
fn resolve_daemon_run_args(args: &[String], env_data: Option<PathBuf>) -> DaemonRunArgs {
    let data_env = env_data
        .unwrap_or_else(|| PathBuf::from("/data/adb/modules/nora_adblock/data"));
    let bin = args.first().cloned().unwrap_or_default();
    let log = match args.get(1).filter(|s| !s.is_empty()) {
        Some(l) => PathBuf::from(l),
        None => data_env.join("log/daemon.log"),
    };
    let err = match args.get(2).filter(|s| !s.is_empty()) {
        Some(e) => PathBuf::from(e),
        None => PathBuf::from(format!("{}.stderr", log.display())),
    };
    DaemonRunArgs {
        bin,
        log,
        err,
        data_env,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum LockDecision {
    /// 死锁/无主超龄：清掉重试。
    Clear,
    /// 活锁或无主写窗口内：等。
    Wait,
}
/// 单飞锁判定（shell r69）：owner 合法 pid 且已死 -> 清；owner
/// 缺失/非法且锁龄 >3 秒 -> 清（给 owner 写窗口）；其余等。
fn lock_decision(owner_raw: &str, lock_mtime: i64, now: i64, owner_alive: bool) -> LockDecision {
    let owner = owner_raw.split_whitespace().next().unwrap_or("");
    let valid = !owner.is_empty() && owner.chars().all(|c| c.is_ascii_digit());
    if valid {
        if owner_alive {
            LockDecision::Wait
        } else {
            LockDecision::Clear
        }
    } else if lock_mtime > 0 && now > 0 && now - lock_mtime > 3 {
        LockDecision::Clear
    } else {
        LockDecision::Wait
    }
}

/// waitpid status 解码成 shell $? 口径：正常退出 rc=退出码
/// signal=0；被信号杀 rc=128+信号号。
fn decode_wait_status(status: i32) -> (i32, i32) {
    let sig = status & 0x7f;
    if sig == 0 {
        ((status >> 8) & 0xff, 0)
    } else {
        (128 + sig, sig)
    }
}
fn exited_line(stamp: &str, rc: i32, sig: i32, uptime_s: i64) -> String {
    let note = if sig == SIG_KILL {
        " (SIGKILL: 常见于 OOM/lowmemorykiller 或手动强杀)"
    } else {
        ""
    };
    format!("{stamp} daemon exited rc={rc} signal={sig} uptime={uptime_s}s{note}")
}
fn crash_line(stamp: &str, rc: i32, sig: i32, uptime_s: i64, wrapper_pid: u32) -> String {
    format!("{stamp} exit rc={rc} signal={sig} uptime={uptime_s}s wrapper={wrapper_pid}")
}
fn tail_lines(text: &str, n: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

static CHILD_PID: AtomicI32 = AtomicI32::new(0);
static KILL_TIMER_ARMED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_daemon_run_signal(sig: i32) {
    let child = CHILD_PID.load(Ordering::SeqCst);
    if child <= 0 {
        return;
    }
    unsafe { crate::sys::kill(child, sig) };
    // TERM/INT 转发后守护若卡死不退，10 秒后验 cmdline 身份强杀
    // （防子进程已退、pid 被复用时误杀），与 shell _fwd 同口径。
    if (sig == SIG_TERM || sig == SIG_INT)
        && !KILL_TIMER_ARMED.swap(true, Ordering::SeqCst)
    {
        let pid = unsafe { crate::sys::fork() };
        if pid == 0 {
            std::thread::sleep(std::time::Duration::from_secs(10));
            let cmd = read_lossy(&PathBuf::from(format!("/proc/{child}/cmdline")));
            if cmd.contains("nora-adblockd") {
                unsafe { crate::sys::kill(child, SIG_KILL) };
            }
            unsafe { crate::sys::_exit(0) };
        }
    }
}

/// 进程内 detach：setsid（NORA_DETACHED=1 时拉起方已 detach，
/// 跳过）+ 0/1/2=/dev/null + 关全部非 CLOEXEC 继承 fd（含管理
/// 器管道 fd>=10）。等价 shell 入口 --detach trampoline +
/// exec </dev/null >/dev/null 2>&1，但不 re-exec、pid 不变。
fn isolate_self() {
    if std::env::var("NORA_DETACHED").as_deref() != Ok("1") {
        unsafe { crate::sys::setsid() };
    }
    let devnull = match std::ffi::CString::new("/dev/null") {
        Ok(c) => unsafe { crate::sys::open(c.as_ptr() as *const u8, crate::sys::O_RDWR, 0o644) },
        Err(_) => -1,
    };
    if devnull >= 0 {
        for fd in 0..=2 {
            unsafe { crate::sys::dup2(devnull, fd) };
        }
        if devnull > 2 {
            unsafe { crate::sys::close(devnull) };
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
}

struct DaemonRunLock {
    lock: PathBuf,
    pidfile: PathBuf,
    pid: u32,
}
impl Drop for DaemonRunLock {
    fn drop(&mut self) {
        // 只清自己持有的锁/pidfile（owner 已被接管时不删别人的）。
        let owner = read_lossy(&self.lock.join("owner"));
        if owner.split_whitespace().next() == Some(self.pid.to_string().as_str()) {
            let _ = std::fs::remove_dir_all(&self.lock);
        }
        let cur = read_lossy(&self.pidfile);
        if cur.split_whitespace().next() == Some(self.pid.to_string().as_str()) {
            let _ = std::fs::remove_file(&self.pidfile);
        }
    }
}

pub fn daemon_run_cmd(args: &[String]) -> i32 {
    daemon_run_inner(args, 50, true)
}

/// lock_waits：单飞锁等待轮数（每轮 0.2 秒，shell 50 轮=10 秒；
/// 单测传小值）。isolate：进程内 detach + 装信号转发（单测关，
/// 防动测试进程的 stdio/fd/信号）。
fn daemon_run_inner(args: &[String], lock_waits: u32, isolate: bool) -> i32 {
    let a = resolve_daemon_run_args(args, env_path("NORA_DATA_DIR"));
    if a.bin.is_empty() {
        eprintln!("daemon-run: 缺少守护二进制路径");
        return 2;
    }
    if !heal_exec(Path::new(&a.bin)) {
        eprintln!("daemon-run: 守护二进制不可执行: {}", a.bin);
        return 2;
    }
    // 日志目录不可写就非零退出，不假装启动成功（守护输出无处
    // 落盘等于盲跑）。
    for f in [&a.log, &a.err] {
        if let Some(d) = f.parent() {
            if !d.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(d);
            }
        }
        if std::fs::OpenOptions::new().append(true).create(true).open(f).is_err() {
            eprintln!("daemon-run: 日志不可写: {}", f.display());
            return 3;
        }
    }
    // wrapper 单飞：等最多 10 秒，旧 wrapper 收尾就等它释放；
    // 超时仍被占说明旧守护大概率还活着，本轮直接退出不双拉。
    // r222: log 在 data/log/ 下, data 目录是其父级; 旧式
    // 直接传 data/daemon.log 时父级即 data。
    let data_dir = a
        .log
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| {
            if d.file_name().map(|n| n == "log").unwrap_or(false) {
                d.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| d.to_path_buf())
            } else {
                d.to_path_buf()
            }
        })
        .unwrap_or_else(|| PathBuf::from("."));
    crate::paths::ensure_layout(&data_dir);
    let lock = data_dir.join("run/.daemon-run.lock");
    let mut got = false;
    let mut owner_seen = String::new();
    let mut waits = 0u32;
    while waits < lock_waits {
        if std::fs::create_dir(&lock).is_ok() {
            got = true;
            break;
        }
        owner_seen = read_lossy(&lock.join("owner"));
        let owner_pid: i64 = owner_seen
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        match lock_decision(
            &owner_seen,
            mtime_epoch(&lock),
            epoch(),
            pid_alive(owner_pid),
        ) {
            LockDecision::Clear => {
                if std::fs::remove_dir_all(&lock).is_ok() {
                    continue;
                }
                // 清不掉（权限等）落到等待计数，防 shell 版同款
                // 紧循环无限转。
            }
            LockDecision::Wait => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        waits += 1;
    }
    if !got {
        let owner = owner_seen.split_whitespace().next().unwrap_or("?");
        append_line(
            &a.log,
            &format!(
                "{} daemon-run: another wrapper (pid={owner}) still active after 10s, not starting a second daemon",
                now_stamp()
            ),
        );
        return 0;
    }
    let self_pid = std::process::id();
    let _ = std::fs::write(lock.join("owner"), format!("{self_pid} {}\n", epoch()));
    let pidfile = data_dir.join("run/daemon-run.pid");
    let _ = std::fs::write(&pidfile, format!("{self_pid}\n"));
    let _lock_guard = DaemonRunLock {
        lock,
        pidfile,
        pid: self_pid,
    };
    // stderr 按轮次分隔：留两轮（.1/.2），本轮从空文件开始，
    // 回灌进 daemon.log 的只是本轮的。
    if file_size(&a.err) > 0 {
        let err1 = PathBuf::from(format!("{}.1", a.err.display()));
        let err2 = PathBuf::from(format!("{}.2", a.err.display()));
        if err1.is_file() {
            let _ = std::fs::rename(&err1, &err2);
        }
        if std::fs::rename(&a.err, &err1).is_err() {
            let _ = std::fs::write(&a.err, b"");
        }
    }
    append_line(
        &a.log,
        &format!("{} daemon-run: start pid={self_pid} bin={}", now_stamp(), a.bin),
    );
    append_line(
        &a.err,
        &format!("{} daemon-run: stderr 本轮开始 (wrapper pid={self_pid})", now_stamp()),
    );
    let start_up = crate::sys::uptime_secs() as i64;

    if isolate {
        isolate_self();
        CHILD_PID.store(0, Ordering::SeqCst);
        KILL_TIMER_ARMED.store(false, Ordering::SeqCst);
        for sig in [SIG_TERM, SIG_INT, SIG_HUP, SIG_USR1, SIG_USR2] {
            unsafe { crate::sys::signal(sig, on_daemon_run_signal as *const () as usize) };
        }
    }
    let log_f = std::fs::OpenOptions::new().append(true).create(true).open(&a.log);
    let err_f = std::fs::OpenOptions::new().append(true).create(true).open(&a.err);
    let mut cmd = std::process::Command::new(&a.bin);
    cmd.arg("--start")
        .stdin(std::process::Stdio::null())
        .env("TZ", daemon_run_tz(&crate::tz::read_persist_timezone()))
        .env("NORA_ADBLOCK_DIR", &a.data_env)
        .env("NORA_DETACHED", "1");
    match log_f {
        Ok(f) => {
            cmd.stdout(f);
        }
        Err(_) => {
            cmd.stdout(std::process::Stdio::null());
        }
    }
    match err_f {
        Ok(f) => {
            cmd.stderr(f);
        }
        Err(_) => {
            cmd.stderr(std::process::Stdio::null());
        }
    }
    let (rc, sig) = match cmd.spawn() {
        Ok(child) => {
            let child_pid = child.id() as i32;
            CHILD_PID.store(child_pid, Ordering::SeqCst);
            // wait 被信号转发打断（EINTR）时子进程可能还活着，
            // 继续等它真退出；Child 句柄 drop 不杀子进程，
            // waitpid 已回收。
            let mut result = (127, 0);
            loop {
                let mut status: i32 = 0;
                let r = unsafe { crate::sys::waitpid(child_pid, &mut status, 0) };
                if r == child_pid {
                    result = decode_wait_status(status);
                    break;
                }
                if crate::sys::errno() != crate::sys::EINTR {
                    break;
                }
            }
            CHILD_PID.store(0, Ordering::SeqCst);
            result
        }
        Err(e) => {
            append_line(&a.err, &format!("daemon-run: spawn failed: {e}"));
            (127, 0)
        }
    };
    if isolate {
        for sig in [SIG_TERM, SIG_INT, SIG_HUP, SIG_USR1, SIG_USR2] {
            unsafe { crate::sys::signal(sig, 0) };
        }
    }
    // 守护已退出、fd 已关，此时可安全轮转超限的 daemon.log。
    if file_size(&a.log) >= 4_194_304 {
        let log1 = PathBuf::from(format!("{}.1", a.log.display()));
        if std::fs::copy(&a.log, &log1).is_ok() {
            let _ = std::fs::write(&a.log, b"");
        }
    }
    // stderr 本轮最后 20 行回灌 daemon.log（bind 失败/fatal
    // 这类只有 stderr 里有）。
    if file_size(&a.err) > 0 {
        append_line(&a.log, &format!("{} daemon stderr (本轮最后 20 行):", now_stamp()));
        let text = read_lossy(&a.err);
        for line in tail_lines(&text, 20) {
            append_line(&a.log, line);
        }
    }
    let end_up = crate::sys::uptime_secs() as i64;
    let uptime_s = (end_up - start_up).max(0);
    append_line(&a.log, &exited_line(&now_stamp(), rc, sig, uptime_s));
    // 崩溃史单独一份小日志（daemon.log 轮转/重装不冲掉），
    // 64KiB 封顶轮转一份。
    let crash = data_dir.join("log/daemon.crash.log");
    if file_size(&crash) >= 65_536 {
        let _ = std::fs::rename(&crash, PathBuf::from(format!("{}.1", crash.display())));
    }
    append_line(
        &crash,
        &crash_line(&now_stamp(), rc, sig, uptime_s, self_pid),
    );
    // 退出码透传，不无条件 exit 0 掩盖守护崩溃。
    rc
}

// ================= emulated-soft-reboot =================

/// 看护 cmdline 判定：旧 shell 看护（service.sh 路径）与 Rust
/// 看护（`<moddir>/nora-adblockd[-arm64] watchdog`）都认。
/// Rust 形态要求 argv0 带本模块路径标记，防误杀同名进程；
/// 守护本体（--start/无参）与其它子命令不匹配。
fn is_watchdog_cmdline(parts: &[String], moddir: &Path) -> bool {
    if parts.is_empty() {
        return false;
    }
    let moddir_s = moddir.to_string_lossy();
    let shell_form = parts.iter().any(|p| {
        p.contains(&format!("{moddir_s}/service.sh"))
            || p.contains("/nora_adblock/service.sh")
            || p.contains("/nora_adblock_temproot/service.sh")
    });
    if shell_form {
        return true;
    }
    if parts.len() < 2 || parts[1] != "watchdog" {
        return false;
    }
    let base = crate::util::basename(&parts[0]);
    if base != "nora-adblockd" && base != "nora-adblockd-arm64" {
        return false;
    }
    parts[0].starts_with(&format!("{moddir_s}/"))
        || parts[0].contains("/nora_adblock/")
        || parts[0].contains("/nora_adblock_temproot/")
}

pub fn emulated_soft_reboot_cmd(args: &[String]) -> i32 {
    let mut moddir_arg: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--moddir" if i + 1 < args.len() => {
                moddir_arg = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            a if !a.starts_with('-') && moddir_arg.is_none() => {
                moddir_arg = Some(PathBuf::from(a));
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    let moddir = moddir_arg.unwrap_or_else(moddir_resolve);
    emulated_soft_reboot_inner(&moddir, None)
}

/// force_stop_argv：单测注入（生产 None = 本二进制 force-stop，
/// 经 --detach 拉起关 fd>=10）。
fn emulated_soft_reboot_inner(moddir: &Path, force_stop_argv: Option<Vec<String>>) -> i32 {
    // r124 chmod 自愈：bin 执行位丢失先补。
    for b in [
        moddir.join("nora-adblockd"),
        moddir.join("bin/nora-adblockd-arm64"),
        moddir.join("bin/nora-ipblock-arm64"),
        moddir.join("bin/ipset-arm64"),
    ] {
        if b.is_file() && !is_exec(&b) {
            let _ = std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o755));
        }
    }
    // 模块不在（adblock.sh 与 module.prop 都没了）零副作用退出；
    // remove 标志在也只做停守护清链，不自卸载不删目录。
    if !moddir.join("nora-adblockd").is_file() && !moddir.join("module.prop").is_file() {
        return 0;
    }
    // 先停看护（验 cmdline），防旧看护在软重启后继续用旧代码
    // 跑、与新 service 双看护；再停守护清链。
    let self_pid = std::process::id() as i64;
    let mut killed: Vec<i64> = Vec::new();
    for lock_owner in [
        moddir.join("data/run/.service.lock/owner"),
        PathBuf::from("/data/adb/modules/nora_adblock/data/run/.service.lock/owner"),
        PathBuf::from("/data/adb/modules_update/nora_adblock/data/run/.service.lock/owner"),
    ] {
        if !lock_owner.is_file() {
            continue;
        }
        let owner = read_lossy(&lock_owner);
        let Some(pid) = owner
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<i64>().ok())
        else {
            continue;
        };
        if pid <= 0 || pid == self_pid || killed.contains(&pid) {
            continue;
        }
        let parts = crate::util::proc_cmdline(pid as i32).unwrap_or_default();
        if is_watchdog_cmdline(&parts, moddir) {
            unsafe { crate::sys::kill(pid as i32, SIG_TERM) };
            killed.push(pid);
        }
    }
    // force-stop 有界 4 秒（ksud 阻塞上限约 5 秒）：经 --detach
    // 关继承 fd，超时 TERM 收尾；只停守护清链，不改 ENABLED。
    let argv = force_stop_argv.unwrap_or_else(|| {
        let exe = crate::util::self_exe_string(&(moddir.join("nora-adblockd")));
        vec![exe.clone(), "--detach".into(), "--".into(), exe, "force-stop".into()]
    });
    if !argv.is_empty() {
        let data = moddir.join("data");
        let mut cmd = std::process::Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .env("NORA_MODDIR", moddir);
        if env_path("NORA_DATA_DIR").is_none() {
            cmd.env("NORA_DATA_DIR", &data)
                .env("NORA_ADBLOCK_DIR", &data)
                .env("NORA_LIST_DIR", data.join("lists"));
        }
        if let Ok(mut child) = cmd.spawn() {
            let deadline =
                std::time::Instant::now() + std::time::Duration::from_secs(4);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            }
        }
    }
    // force-stop 写的维护标志（180s）必须清掉，否则软重启后新
    // service 看到维护态不拉守护；面板缓存一并清。
    for p in [
        moddir.join("data/run/.panel_core.cache"),
        moddir.join("data/run/.panel_tools.cache"),
        PathBuf::from("/data/adb/modules/nora_adblock/data/run/.panel_core.cache"),
        PathBuf::from("/data/adb/modules/nora_adblock/data/run/.panel_tools.cache"),
        moddir.join("data/run/.maintain-stop"),
        PathBuf::from("/data/adb/modules/nora_adblock/data/run/.maintain-stop"),
        PathBuf::from("/data/adb/modules_update/nora_adblock/data/run/.maintain-stop"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nora-entry-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn parts(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn wait_status_decode() {
        assert_eq!(decode_wait_status(0), (0, 0));
        assert_eq!(decode_wait_status(1 << 8), (1, 0));
        assert_eq!(decode_wait_status(2 << 8), (2, 0));
        assert_eq!(decode_wait_status(9), (137, 9));
        assert_eq!(decode_wait_status(15), (143, 15));
        assert!(exited_line("t", 137, 9, 3).contains("SIGKILL"));
        assert!(!exited_line("t", 0, 0, 3).contains("SIGKILL"));
        assert_eq!(
            crash_line("t", 1, 0, 5, 42),
            "t exit rc=1 signal=0 uptime=5s wrapper=42"
        );
    }

    #[test]
    fn tz_and_args() {
        assert_eq!(daemon_run_tz("Asia/Shanghai"), "CST-8");
        assert_eq!(daemon_run_tz(""), "CST-8");
        assert_eq!(daemon_run_tz("Asia/Tokyo"), "JST-9");
        assert_eq!(daemon_run_tz("Asia/Kolkata"), "IST-5:30");
        assert_eq!(daemon_run_tz("Europe/Berlin"), "Europe/Berlin");
        let a = resolve_daemon_run_args(&parts(&["/m/nora-adblockd"]), None);
        assert_eq!(a.log, PathBuf::from("/data/adb/modules/nora_adblock/data/log/daemon.log"));
        assert_eq!(
            a.err,
            PathBuf::from("/data/adb/modules/nora_adblock/data/log/daemon.log.stderr")
        );
        let a = resolve_daemon_run_args(
            &parts(&["/m/bin", "/d/daemon.log"]),
            Some(PathBuf::from("/env/data")),
        );
        assert_eq!(a.err, PathBuf::from("/d/daemon.log.stderr"));
        assert_eq!(a.data_env, PathBuf::from("/env/data"));
        let a = resolve_daemon_run_args(&parts(&["/m/bin", "", "/d/e.log"]), None);
        assert_eq!(a.err, PathBuf::from("/d/e.log"));
    }

    #[test]
    fn lock_decisions() {
        // 活锁等、死锁清
        assert_eq!(lock_decision("123 999\n", 100, 1000, true), LockDecision::Wait);
        assert_eq!(lock_decision("123 999\n", 100, 1000, false), LockDecision::Clear);
        // owner 缺失/非法：3 秒写窗口内等、超龄清
        assert_eq!(lock_decision("", 1000, 1003, false), LockDecision::Wait);
        assert_eq!(lock_decision("", 1000, 1004, false), LockDecision::Clear);
        assert_eq!(lock_decision("abc\n", 1000, 1004, false), LockDecision::Clear);
        assert_eq!(lock_decision("", 0, 1004, false), LockDecision::Wait);
    }

    #[test]
    fn tail_and_watchdog_match() {
        let text = (1..=25).map(|i| format!("l{i}")).collect::<Vec<_>>().join("\n");
        let t = tail_lines(&text, 20);
        assert_eq!(t.len(), 20);
        assert_eq!(t[0], "l6");
        let m = Path::new("/data/adb/modules/nora_adblock");
        // Rust 看护：正式/update/temproot/bin 种子位都认
        assert!(is_watchdog_cmdline(
            &parts(&["/data/adb/modules/nora_adblock/nora-adblockd", "watchdog"]),
            m
        ));
        assert!(is_watchdog_cmdline(
            &parts(&[
                "/data/adb/modules_update/nora_adblock/bin/nora-adblockd-arm64",
                "watchdog",
                "--moddir",
                "/x"
            ]),
            m
        ));
        assert!(is_watchdog_cmdline(
            &parts(&["/data/adb/nora_adblock_temproot/nora-adblockd", "watchdog"]),
            m
        ));
        // 旧 shell 看护仍认
        assert!(is_watchdog_cmdline(
            &parts(&["sh", "/data/adb/modules/nora_adblock/service.sh"]),
            m
        ));
        // 守护本体/其它子命令/别家同名进程不误杀
        assert!(!is_watchdog_cmdline(
            &parts(&["/data/adb/modules/nora_adblock/nora-adblockd", "--start"]),
            m
        ));
        assert!(!is_watchdog_cmdline(
            &parts(&["/data/adb/modules/nora_adblock/nora-adblockd", "daemon-run", "/x"]),
            m
        ));
        assert!(!is_watchdog_cmdline(&parts(&["/other/nora-adblockd", "watchdog"]), m));
        assert!(!is_watchdog_cmdline(&parts(&["nora-adblockd", "watchdog"]), m));
        assert!(!is_watchdog_cmdline(&[], m));
    }

    #[test]
    fn daemon_run_integration() {
        if !Path::new("/bin/true").is_file() || !Path::new("/bin/false").is_file() {
            return;
        }
        let d = tmpdir("run");
        let data = d.join("data");
        crate::paths::ensure_layout(&data);
        let log = data.join("log/daemon.log");
        let err = data.join("log/daemon.stderr");
        // 上一轮 stderr 留 .1、本轮回灌
        std::fs::write(&err, "old stderr\n").unwrap();
        let rc = daemon_run_inner(
            &parts(&["/bin/true", &log.to_string_lossy(), &err.to_string_lossy()]),
            2,
            false,
        );
        assert_eq!(rc, 0);
        let log_text = read_lossy(&log);
        assert!(log_text.contains("daemon-run: start pid="), "{log_text}");
        assert!(log_text.contains("daemon exited rc=0 signal=0"), "{log_text}");
        assert!(log_text.contains("daemon stderr (本轮最后 20 行):"), "{log_text}");
        assert_eq!(read_lossy(&PathBuf::from(format!("{}.1", err.display()))), "old stderr\n");
        assert!(read_lossy(&data.join("log/daemon.crash.log")).contains("exit rc=0"));
        assert!(!data.join("run/.daemon-run.lock").exists());
        assert!(!data.join("run/daemon-run.pid").exists());
        // 退出码透传
        let rc = daemon_run_inner(
            &parts(&["/bin/false", &log.to_string_lossy(), &err.to_string_lossy()]),
            2,
            false,
        );
        assert_eq!(rc, 1);
        assert!(read_lossy(&log).contains("daemon exited rc=1 signal=0"));
        // 缺 bin / 不可执行 / 日志不可写
        assert_eq!(daemon_run_inner(&[], 2, false), 2);
        assert_eq!(
            daemon_run_inner(&parts(&["/nonexistent/nora-adblockd"]), 2, false),
            2
        );
        let bad_log = d.join("nope/daemon.log");
        std::fs::write(d.join("nope"), "file not dir").unwrap();
        assert_eq!(
            daemon_run_inner(
                &parts(&["/bin/true", &bad_log.to_string_lossy()]),
                2,
                false
            ),
            3
        );
        // 活锁：不双拉、rc=0、日志留痕、别人的锁不动
        let lock = data.join("run/.daemon-run.lock");
        std::fs::create_dir_all(&lock).unwrap();
        std::fs::write(lock.join("owner"), format!("{} {}\n", std::process::id(), epoch()))
            .unwrap();
        let rc = daemon_run_inner(
            &parts(&["/bin/true", &log.to_string_lossy(), &err.to_string_lossy()]),
            2,
            false,
        );
        assert_eq!(rc, 0);
        assert!(read_lossy(&log).contains("another wrapper"));
        assert!(lock.is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn emulated_soft_reboot_integration() {
        let d = tmpdir("sr");
        let moddir = d.join("mod");
        let data = moddir.join("data");
        crate::paths::ensure_layout(&data);
        // 模块不在：零副作用
        assert_eq!(
            emulated_soft_reboot_inner(&moddir, Some(parts(&["/bin/true"]))),
            0
        );
        std::fs::write(moddir.join("module.prop"), "id=nora_adblock\n").unwrap();
        for f in ["run/.panel_core.cache", "run/.panel_tools.cache", "run/.maintain-stop"] {
            std::fs::write(data.join(f), "x\n").unwrap();
        }
        // 看护锁 owner 是自己：绝不杀自己
        let lock = data.join("run/.service.lock");
        std::fs::create_dir_all(&lock).unwrap();
        std::fs::write(lock.join("owner"), format!("{} {}\n", std::process::id(), epoch()))
            .unwrap();
        assert_eq!(
            emulated_soft_reboot_inner(&moddir, Some(parts(&["/bin/true"]))),
            0
        );
        for f in ["run/.panel_core.cache", "run/.panel_tools.cache", "run/.maintain-stop"] {
            assert!(!data.join(f).exists(), "{f} not cleared");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
