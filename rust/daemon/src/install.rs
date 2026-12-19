//! r123 第三批 Rust 化：安装 / 迁移 / 临时 root / 开机早期 / 卸载 /
//! Action 入口。逐项移植 fix55 的 customize.sh（保留段）、
//! customize-impl.sh（安装本体）、migrate.sh、temproot.sh、
//! post-fs-data.sh、uninstall.sh、action.sh，文案与退出码与 shell
//! 版同口径。emulated-soft-reboot.sh 已迁 entry.rs 子命令
//! emulated-soft-reboot（杀看护匹配 Rust watchdog）。
//!
//! 集成约定（父级在 main.rs 接线，本文件不改其它文件）：
//!   mod install;
//!   "install"      => install::install_cmd(&args[2..]),
//!   "migrate"      => install::migrate_cmd(),
//!   "temproot"     => install::temproot_cmd(&args[2..]),
//!   "post-fs-data" => install::post_fs_data_cmd(),
//!   "uninstall"    => install::uninstall_cmd(),
//!   "action"       => install::action_cmd(),
//! 入口脚本变薄壳 exec 本二进制；二进制缺失时 shell 兜底保留原脚本
//! 本体（父级负责）。注意 customize-impl 阶段 $MODPATH/nora-adblockd
//! 尚不存在（impl 才把 bin/nora-adblockd-arm64 拷到模块根），薄壳
//! 必须优先 exec "$MODPATH/bin/nora-adblockd-arm64" install …，
//! 其次 "$MODPATH/nora-adblockd"；customize.sh 保留段同理走
//! `install --keep-only "$MODPATH"`，该模式零 spawn、零后台、只做
//! 前台同步文件复制，与 r102 学来的 customize 写法同口径，绝不占
//! 安装器管道。post-fs-data 薄壳仍须先经 `--detach --` trampoline
//! （setsid + 0/1/2=/dev/null + 关 fd>=10）再 exec 本子命令；本文件
//! 内部 spawn 的长驻/后台任务一律再走 `--detach` 或 fork+setsid+
//! 关 fd，绝不占拉起方管道。
//!
//! install_cmd 参数：[--keep-only] [--modpath <dir>] [--data <dir>]
//! [--arch <abi>] [MODPATH]。MODPATH 缺省 env MODPATH / NORA_MODDIR /
//! 自身 exe 位置；DATA 缺省 env NORA_DATA_DIR / $MODPATH/data。
//! temproot_cmd 参数：[--selfdir <dir>] [--dest <dir>]
//! [install|start|stop|status|mode|soft-reboot|uninstall|diag]
//! （缺省 status；SELFDIR 缺省 env NORA_TEMPROOT_SELFDIR / exe 位置，
//! DEST 缺省 env NORA_TEMPROOT_DEST / /data/adb/nora_adblock_temproot）。
//! migrate/uninstall/action/post-fs-data 无参数，路径走 env
//! （NORA_MODDIR、NORA_DATA_DIR、NORA_OLD_DATA_DIR、
//! NORA_LEGACY_MODULE_DIR、NORA_TEMPROOT_DEST）覆盖供沙箱，缺省与
//! shell 版逐字一致。
//!
//! 铁律（本批不许破）：
//! - 配置/数据/档位/主题绝不重置：.rust_config_v1 已存在时 config
//!   原样保留（customize 保留段拷、impl 种子清理前内存抢救、迁移
//!   后原样放回），只补缺失键 + 派生键按 IPBLK_MODE 对齐；旧配置
//!   清一次换 Rust 配置只发生在标记缺失时（r107 语义）。
//! - 禁止在 modules_update 下建 data 目录：目标在 modules_update
//!   且其模块目录无 module.prop（毒目录/残留）时拒绝创建；真
//!   staging（module.prop 在）才允许用包内已有的 data/。
//! - root 模式只认官方信号 KSU_RUNTIME_MODE / KSU_LATE_LOAD
//!   （late-load=越狱、lkm=永久、built-in=GKI），无 BL 信号、无
//!   音量键；旧 root_mode.user 选择只在官方信号缺失时兜底。
//! - 卸载 staging 误跑零副作用退出（r61）；删目录只删 data 与
//!   运行时残留，代码目录留管理器收尾（1.5.1-r1）。
//!
//! 仍需 shell 的部分（本文件内回调，全部有界或 detached）：
//! - iprev-ensure（IP 层本体 ipblk.rs）：post-fs-data 延时补链
//!   档位 2 时优先走本二进制子命令，旧二进制无该子命令时退
//!   adblock.sh iprev-ensure；ensure 同理退 adblock.sh ensure。
//! - temproot status 的 running=/state_class= 仍走 adblock.sh
//!   status（sec_status 无 Rust 等价入口）；start/stop/force-stop/
//!   update-rules/diag-export 优先本二进制子命令（按二进制内含
//!   子命令名字符串探测），缺失退 shell。
//! - 外部系统命令 restorecon / getprop / pm / am / settings /
//!   iptables / ip6tables / ipset / nft / ip / ksud 仍是外部
//!   程序，argv 数组 exec、绝不拼 shell 字符串。
//! - emulated-soft-reboot 已迁 entry.rs：停看护（service.sh 与
//!   Rust watchdog 都认）+ 本二进制 force-stop + 清维护标志。
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const FORMAL_MODDIR: &str = "/data/adb/modules/nora_adblock";
const UPDATE_MODDIR: &str = "/data/adb/modules_update/nora_adblock";
const OLD_DATA_DIR: &str = "/data/adb/nora_adblock";
const TEMPROOT_DEST: &str = "/data/adb/nora_adblock_temproot";
const WEBUI_PKG: &str = "io.github.a13e300.ksuwebui";

/// 包内 data/ 种子（customize-impl 校验 + 播种清单，逐字一致）。
// r222: 包内 data 布局同新布局 (config 顶层, 名单 lists/)
const SEED_FILES: [&str; 11] = [
    "config",
    "lists/blocklist.txt",
    "lists/whitelist.txt",
    "lists/block_wildcard.txt",
    "lists/allow_wildcard.txt",
    "lists/safety_whitelist.txt",
    "lists/rule_sources.txt",
    "lists/doh_hosts.txt",
    "lists/doh_nets.txt",
    "lists/user_blocklist.txt",
    "lists/user_whitelist.txt",
];
/// 包内脚本校验清单。入口脚本变薄壳后仍须存在（薄壳即文件本身）；
/// 若父级决定删某个脚本而不是留薄壳，须同步从此清单移除，否则
/// 安装会按包损坏 abort（与 shell 版同口径）。
const REQUIRED_SCRIPTS: [&str; 5] = [
    "service.sh",
    "uninstall.sh",
    "post-fs-data.sh",
    "late-load.sh",
    "action.sh",
];
/// r221: 已删薄壳存量 (升级/临时 root 安装时一律清掉, 不留)。
pub(crate) const DELETED_WRAPPERS: [&str; 9] = [
    "adblock.sh", "panel.sh", "ipblk.sh", "migrate.sh", "daemon-run.sh",
    "temproot.sh", "emulated-soft-reboot.sh", "ecom-guard.sh", "customize-impl.sh",
];
/// customize 保留段清单（r102/r111/r113，逐字一致）。
const KEEP_FILES: [&str; 15] = [
    ".installed-vc",
    ".rust_config_v1",
    "user_blocklist.txt",
    "user_whitelist.txt",
    "app_rules.tsv",
    "app_domains.tsv",
    "root_mode.user",
    ".r27_dns_capture_migrated",
    ".r13_ip_defaults_migrated",
    ".fix55_defaults_migrated",
    ".datadir_migrated",
    "blocked_stats",
    "hour_stats.tsv",
    "block_observe.tsv",
    "app_labels.tsv",
];
const MIGRATION_MARKERS: [&str; 4] = [
    ".r27_dns_capture_migrated",
    ".r13_ip_defaults_migrated",
    ".fix55_defaults_migrated",
    ".datadir_migrated",
];

// ================= 通用小工具 =================

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}
fn env_str(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
fn now_str() -> String {
    crate::tz::format_local(now())
}
fn read_lossy(p: &Path) -> Option<String> {
    std::fs::read(p)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}
fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}
fn is_nonempty_file(p: &Path) -> bool {
    p.is_file() && file_size(p) > 0
}
fn chmod(p: &Path, mode: u32) {
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}
fn trim_cfg(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
}
/// grep -m1 '^key=' | cut -d= -f2-（首行胜，值去 CR 与首尾空白由调用方定）
fn kv_first(text: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    for line in text.lines() {
        if let Some(v) = line.strip_prefix(&prefix) {
            return v.trim_end_matches('\r').to_string();
        }
    }
    String::new()
}
/// nora_cfg：精确读 config 键（末行胜、剥空格/tab/CR）。
fn cfg_value(config_path: &Path, key: &str) -> String {
    let Some(text) = read_lossy(config_path) else {
        return String::new();
    };
    let mut v = String::new();
    for line in text.lines() {
        if let Some(eq) = line.find('=') {
            if &line[..eq] == key {
                v = trim_cfg(&line[eq + 1..]).to_string();
            }
        }
    }
    v
}
/// ENABLED 精确判定：缺键/空=默认开，只有恰好 "1" 才开（r37）。
fn nora_enabled(config_path: &Path) -> bool {
    let v = cfg_value(config_path, "ENABLED");
    v.is_empty() || v == "1"
}
fn boot_id() -> String {
    read_lossy(Path::new("/proc/sys/kernel/random/boot_id"))
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}
fn uptime_secs() -> i64 {
    read_lossy(Path::new("/proc/uptime"))
        .and_then(|t| t.split('.').next().and_then(|v| v.parse::<i64>().ok()))
        .unwrap_or(0)
}
fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let r = unsafe { crate::sys::kill(pid, 0) };
    r == 0 || crate::sys::errno() == crate::sys::EPERM
}
fn cmdline_string(pid: i32) -> String {
    crate::util::proc_cmdline(pid)
        .map(|v| v.join(" "))
        .unwrap_or_default()
}
fn kill_pid(pid: i32, sig: i32) {
    if pid > 0 {
        unsafe { crate::sys::kill(pid, sig) };
    }
}
fn own_uid() -> u32 {
    std::env::var("NORA_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or_else(|| unsafe { crate::sys::getuid() })
}
/// 自身 exe 所在模块目录（$MODDIR/nora-adblockd 或 $MODDIR/bin/…）。
fn exe_moddir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    if parent.file_name().map(|n| n == "bin").unwrap_or(false) {
        if let Some(gp) = parent.parent() {
            return Some(gp.to_path_buf());
        }
    }
    Some(parent.to_path_buf())
}
fn resolve_moddir(arg: Option<PathBuf>) -> PathBuf {
    if let Some(p) = arg {
        return absolutize(p);
    }
    if let Some(p) = env_path("NORA_MODDIR") {
        return absolutize(p);
    }
    if let Some(p) = exe_moddir() {
        return p;
    }
    PathBuf::from(FORMAL_MODDIR)
}
fn absolutize(p: PathBuf) -> PathBuf {
    if p.is_absolute() {
        return p;
    }
    match std::env::current_dir() {
        Ok(cwd) => cwd.join(p),
        Err(_) => p,
    }
}
fn is_staging(moddir: &Path) -> bool {
    moddir.to_string_lossy().contains("/modules_update/")
}
/// modules_update 毒目录护栏：目标在 modules_update 下且其模块目录
/// 无 module.prop 时绝不建 data 目录（KernelSU 开机换目录会拿空
/// data 替换正式模块，模块掉失根因）。真 staging（prop 在）放行。
fn ensure_data_dir(data: &Path) -> bool {
    let s = data.to_string_lossy().into_owned();
    if let Some(pos) = s.find("/modules_update/") {
        // 模块目录 = …/modules_update/<id>（data 的父级或其祖先）
        let rest = &s[pos + "/modules_update/".len()..];
        let id = rest.split('/').next().unwrap_or("");
        let moddir = PathBuf::from(format!("{}/modules_update/{}", &s[..pos], id));
        if !moddir.join("module.prop").is_file() {
            return false;
        }
    }
    // r222: data + lists/run/log 一并建
    crate::paths::ensure_layout(data);
    data.is_dir()
}
/// 原子写（同目录 tmp + rename，0644），失败清 tmp。
fn write_atomic(path: &Path, body: &[u8]) -> bool {
    crate::util::write_file_atomic(path, body).is_ok()
}
fn copy_file(src: &Path, dst: &Path) -> bool {
    if src == dst {
        return true;
    }
    crate::paths::ensure_parent(dst);
    std::fs::copy(src, dst).is_ok()
}
/// tmp+mv 原子复制（运行中 shell/守护保持旧 inode，不读截断文件）。
fn copy_atomic(src: &Path, dst: &Path) -> bool {
    if src == dst {
        return true;
    }
    // 内容相同不 rename：替换运行中进程的 exe 会让其 current_exe
    // 带 (deleted)，后续 self-exec 全 ENOENT（r152 守护晚起 63s）
    if let (Ok(a), Ok(b)) = (std::fs::read(src), std::fs::read(dst)) {
        if a == b {
            return true;
        }
    }
    let tmp = PathBuf::from(format!(
        "{}.new.{}",
        dst.display(),
        crate::sys::getpid_safe()
    ));
    let ok = std::fs::copy(src, &tmp).is_ok() && std::fs::rename(&tmp, dst).is_ok();
    if !ok {
        let _ = std::fs::remove_file(&tmp);
    }
    ok
}
fn count_lines(p: &Path) -> usize {
    match std::fs::read(p) {
        Ok(b) => {
            b.iter().filter(|&&c| c == b'\n').count()
                + if !b.is_empty() && b[b.len() - 1] != b'\n' {
                    1
                } else {
                    0
                }
        }
        Err(_) => 0,
    }
}
fn count_lines_bytes(b: &[u8]) -> usize {
    b.iter().filter(|&&c| c == b'\n').count()
        + if !b.is_empty() && b[b.len() - 1] != b'\n' {
            1
        } else {
            0
        }
}
/// 简单通配匹配（* 任意串、? 单字符），给缓存清理 glob 用。
fn wildcard_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    fn go(p: &[char], t: &[char]) -> bool {
        if p.is_empty() {
            return t.is_empty();
        }
        match p[0] {
            '*' => (0..=t.len()).any(|i| go(&p[1..], &t[i..])),
            '?' => !t.is_empty() && go(&p[1..], &t[1..]),
            c => !t.is_empty() && t[0] == c && go(&p[1..], &t[1..]),
        }
    }
    go(&p, &t)
}
fn remove_glob(dir: &Path, patterns: &[&str]) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if patterns.iter().any(|p| wildcard_match(p, &name)) {
            let path = e.path();
            if path.is_dir() && !path.is_symlink() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}
/// 二进制内含子命令名字符串探测（旧二进制无新子命令时退 shell，
/// 同 nora_bounded_log 验 --bounded 的口径）。
fn bin_supports(bin: &Path, needle: &str) -> bool {
    let Ok(b) = std::fs::read(bin) else {
        return false;
    };
    let n = needle.as_bytes();
    !n.is_empty() && b.windows(n.len()).any(|w| w == n)
}
fn is_exec(p: &Path) -> bool {
    std::fs::metadata(p)
        .map(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}
/// 模块内可用二进制：根目录优先，其次 bin/ 种子位。
fn module_bin(moddir: &Path) -> Option<PathBuf> {
    let root = moddir.join("nora-adblockd");
    if is_exec(&root) {
        return Some(root);
    }
    let seed = moddir.join("bin/nora-adblockd-arm64");
    if is_exec(&seed) {
        return Some(seed);
    }
    None
}

// ---------- 有界外部命令 / detached spawn ----------

/// 有界运行外部命令（argv 数组，stdin=/dev/null，独立进程组，
/// 超时 TERM 进程组、1 秒后 KILL，返回 124）。capture 时
/// stdout+stderr 落临时文件再读回（防管道塞满死锁）。
fn run_bounded(
    argv: &[String],
    secs: u64,
    envs: &[(String, String)],
    capture: bool,
) -> (i32, String) {
    use std::os::unix::process::CommandExt;
    if argv.is_empty() {
        return (127, String::new());
    }
    // r180: 安装/卸载清链 iptables 走跨进程 gate
    let _slot = if crate::ipt::is_ipt_bin(&argv[0]) {
        match crate::ipt::ipt_slot_wait(Duration::from_secs(10)) {
            Some(g) => Some(g),
            None => return (4, "xtables lock: iptables gate busy".into()),
        }
    } else { None };
    let Some(prog) = crate::util::look_path(&argv[0]) else {
        return (127, String::new());
    };
    let tmp = if capture {
        let d = env_path("TMPDIR").unwrap_or_else(|| PathBuf::from("/data/local/tmp"));
        let _ = std::fs::create_dir_all(&d);
        Some(d.join(format!(
            "nora_install_run.{}.{}",
            crate::sys::getpid_safe(),
            crate::sys::now_unix_ms()
        )))
    } else {
        None
    };
    let mut cmd = std::process::Command::new(&prog);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .process_group(0);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    match &tmp {
        Some(t) => match std::fs::File::create(t) {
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
        },
        None => {
            cmd.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            if let Some(t) = &tmp {
                let _ = std::fs::remove_file(t);
            }
            return (127, String::new());
        }
    };
    let pid = child.id() as i32;
    let deadline = Instant::now() + Duration::from_secs(secs.max(1));
    let rc = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_pid(-pid, crate::sys::SIGTERM);
                    let kd = Instant::now() + Duration::from_secs(1);
                    loop {
                        match child.try_wait() {
                            Ok(Some(_)) => break,
                            _ if Instant::now() >= kd => {
                                kill_pid(-pid, crate::sys::SIGKILL);
                                let _ = child.wait();
                                break;
                            }
                            _ => std::thread::sleep(Duration::from_millis(10)),
                        }
                    }
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break 127,
        }
    };
    let out = match &tmp {
        Some(t) => {
            let s = read_lossy(t).unwrap_or_default();
            let _ = std::fs::remove_file(t);
            s
        }
        None => String::new(),
    };
    (rc, out)
}

/// detached spawn：优先经本二进制 --detach（setsid+关 fd>=10），
/// 二进制不可用时 fork+setsid+关 fd+exec 兜底。绝不占调用方管道。
fn spawn_detached(bin: Option<&Path>, argv: &[String], envs: &[(String, String)]) {
    if argv.is_empty() {
        return;
    }
    if let Some(b) = bin {
        if is_exec(b) && bin_supports(b, "--detach") {
            let mut cmd = std::process::Command::new(b);
            cmd.arg("--detach")
                .arg("--")
                .args(argv)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            for (k, v) in envs {
                cmd.env(k, v);
            }
            if cmd.spawn().is_ok() {
                return;
            }
        }
    }
    // 兜底：fork 子进程 setsid、0/1/2=/dev/null、关全部非 CLOEXEC fd。
    let pid = unsafe { crate::sys::fork() };
    if pid == 0 {
        unsafe { crate::sys::setsid() };
        if let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
        {
            use std::os::unix::io::AsRawFd;
            let fd = f.as_raw_fd();
            unsafe {
                crate::sys::dup2(fd, 0);
                crate::sys::dup2(fd, 1);
                crate::sys::dup2(fd, 2);
            }
        }
        for fd in crate::sys::list_fds() {
            if fd > 2 {
                let close = match crate::sys::fdinfo_flags(fd) {
                    Some(fl) => fl & 0o2000000 == 0,
                    None => {
                        let t = crate::sys::fd_link(fd);
                        t.starts_with("pipe:") || t.starts_with("socket:")
                    }
                };
                if close {
                    unsafe { crate::sys::close(fd) };
                }
            }
        }
        if let Some(prog) = crate::util::look_path(&argv[0]) {
            let mut cmd = std::process::Command::new(&prog);
            cmd.args(&argv[1..]);
            for (k, v) in envs {
                cmd.env(k, v);
            }
            use std::os::unix::process::CommandExt;
            let _ = cmd.exec();
        }
        unsafe { crate::sys::_exit(127) };
    }
}

/// fork 子进程跑闭包并有界等待（迁移类：卡住杀进程组不拖开机/安装）。
/// 子进程 setsid 独立组、输出丢弃，跑完 _exit(rc)。
fn bounded_fork<F: FnOnce() -> i32>(secs: u64, f: F) -> i32 {
    let pid = unsafe { crate::sys::fork() };
    if pid < 0 {
        return f();
    }
    if pid == 0 {
        unsafe { crate::sys::setsid() };
        if let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            unsafe {
                crate::sys::dup2(fd, 0);
                crate::sys::dup2(fd, 1);
                crate::sys::dup2(fd, 2);
            }
        }
        for fd in crate::sys::list_fds() {
            if fd > 2 {
                unsafe { crate::sys::close(fd) };
            }
        }
        let rc = f();
        unsafe { crate::sys::_exit(rc) };
    }
    let deadline = Instant::now() + Duration::from_secs(secs.max(1));
    loop {
        let mut status: i32 = 0;
        let r = unsafe { crate::sys::waitpid(pid, &mut status, crate::sys::WNOHANG) };
        if r == pid {
            return if status & 0x7f == 0 {
                (status >> 8) & 0xff
            } else {
                -1
            };
        }
        if Instant::now() >= deadline {
            kill_pid(-pid, crate::sys::SIGTERM);
            let kd = Instant::now() + Duration::from_secs(1);
            loop {
                let mut st: i32 = 0;
                let r = unsafe { crate::sys::waitpid(pid, &mut st, crate::sys::WNOHANG) };
                if r == pid {
                    return 124;
                }
                if Instant::now() >= kd {
                    kill_pid(-pid, crate::sys::SIGKILL);
                    let mut st: i32 = 0;
                    unsafe { crate::sys::waitpid(pid, &mut st, 0) };
                    return 124;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// 后台删目录（改名后 fork detached 删，不阻塞安装/开机）。
fn bg_remove_dir(path: &Path) {
    let p = path.to_path_buf();
    let pid = unsafe { crate::sys::fork() };
    if pid == 0 {
        unsafe { crate::sys::setsid() };
        for fd in crate::sys::list_fds() {
            if fd > 2 {
                unsafe { crate::sys::close(fd) };
            }
        }
        if p.is_dir() && !p.is_symlink() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
        unsafe { crate::sys::_exit(0) };
    }
    if pid < 0 {
        // fork 失败同步删，宁慢勿留
        if p.is_dir() && !p.is_symlink() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
}

// ================= root 模式识别（官方信号优先） =================

#[derive(Clone, Debug, PartialEq)]
struct RootMode {
    mode: String,       // jailbreak|lkm|gki|persistent|apatch|magisk|unknown
    manager: String,    // kernelsu|apatch|magisk|none
    persistent: String, // 1|0|unknown
    reason: String,
    official: String, // late-load|lkm|built-in|""
    choice: String,   // permanent|temporary|""
}

/// 官方信号归一：KSU_LATE_LOAD=1 即 late-load；只认三值，其余丢弃。
fn official_mode(runtime: &str, late_load: &str) -> String {
    if late_load == "1" {
        return "late-load".to_string();
    }
    match runtime {
        "built-in" | "lkm" | "late-load" => runtime.to_string(),
        _ => String::new(),
    }
}

/// root 模式判定（与 panel root_info / adblock.sh root-mode 同口径）：
/// 官方信号 > 内核模块/boot_stage 启发 > APatch/Magisk > uid0 无
/// 管理器=越狱；旧用户选择只在官方信号缺失时兜底。落盘
/// .ksu_runtime（同 boot）与 root_mode.state（v5 格式逐字兼容）。
fn detect_root_mode(data: &Path) -> RootMode {
    let choice = read_lossy(&data.join("run/root_mode.user"))
        .map(|t| t.lines().next().unwrap_or("").trim().to_string())
        .filter(|s| s == "permanent" || s == "temporary")
        .unwrap_or_default();
    let boot = boot_id();
    let runtime = {
        let a = env_str("NORA_KSU_RUNTIME_MODE");
        if a.is_empty() {
            env_str("KSU_RUNTIME_MODE")
        } else {
            a
        }
    };
    let late = {
        let a = env_str("NORA_KSU_LATE_LOAD");
        if a.is_empty() {
            env_str("KSU_LATE_LOAD")
        } else {
            a
        }
    };
    let mut official = official_mode(&runtime, &late);
    if !official.is_empty() && !boot.is_empty() {
        let cur = read_lossy(&data.join("run/.ksu_runtime")).unwrap_or_default();
        if kv_first(&cur, "boot_id") != boot || kv_first(&cur, "mode") != official {
            let _ = ensure_data_dir(data);
            let _ = write_atomic(
                &data.join("run/.ksu_runtime"),
                format!("boot_id={boot}\nmode={official}\n").as_bytes(),
            );
        }
    } else if official.is_empty() && !boot.is_empty() {
        let cur = read_lossy(&data.join("run/.ksu_runtime")).unwrap_or_default();
        if kv_first(&cur, "boot_id") == boot {
            let m = kv_first(&cur, "mode");
            if matches!(m.as_str(), "built-in" | "lkm" | "late-load") {
                official = m;
            }
        }
    }
    let pm = env_path("NORA_PROC_MODULES").unwrap_or_else(|| PathBuf::from("/proc/modules"));
    let loaded = read_lossy(&pm)
        .map(|t| t.lines().any(|l| l.starts_with("kernelsu ")))
        .unwrap_or(false);
    let sysmod = env_path("NORA_SYS_MODULE_KERNELSU")
        .unwrap_or_else(|| PathBuf::from("/sys/module/kernelsu"));
    let builtin = sysmod.is_dir() && !loaded;
    let bs_path = env_path("NORA_BOOT_STAGE_FILE").unwrap_or_else(|| data.join("run/.boot_stage"));
    let bs = read_lossy(&bs_path).unwrap_or_default();
    let (mut boot_early, mut boot_late) = (false, false);
    if !boot.is_empty() && kv_first(&bs, "boot_id") == boot {
        if let Ok(u) = kv_first(&bs, "uptime").parse::<i64>() {
            if u <= 120 {
                boot_early = true;
            } else {
                boot_late = true;
            }
        }
    }
    let (mut mode, mut mgr, mut persist, mut reason) = (
        "unknown".to_string(),
        "none".to_string(),
        "unknown".to_string(),
        "no_evidence".to_string(),
    );
    if !official.is_empty() {
        mgr = "kernelsu".into();
        match official.as_str() {
            "late-load" => {
                mode = "jailbreak".into();
                persist = "0".into();
                reason = "ksu_official_late_load".into();
            }
            "built-in" => {
                mode = "gki".into();
                persist = "1".into();
                reason = "ksu_official_built_in".into();
            }
            _ => {
                mode = "lkm".into();
                persist = "1".into();
                reason = "ksu_official_lkm".into();
            }
        }
    } else if loaded || builtin || env_str("KSU") == "true" {
        mgr = "kernelsu".into();
        if builtin {
            mode = "gki".into();
            persist = "1".into();
            reason = "builtin_no_proc_module".into();
        } else if loaded {
            if boot_early {
                mode = "lkm".into();
                persist = "1".into();
                reason = "lkm_boot_stage_early".into();
            } else if boot_late {
                mode = "jailbreak".into();
                persist = "0".into();
                reason = "boot_stage_late_soft_reboot".into();
            } else {
                mode = "lkm".into();
                persist = "1".into();
                reason = "lkm_loaded_load_time_unknown".into();
            }
        } else {
            mode = "persistent".into();
            persist = "1".into();
            reason = "ksu_env_driver_hidden".into();
        }
    } else if env_str("APATCH") == "true" || Path::new("/data/adb/apatch").is_dir() {
        mode = "apatch".into();
        mgr = "apatch".into();
        persist = "1".into();
        reason = "apatch_present".into();
    } else if !env_str("MAGISK_VER").is_empty()
        || !env_str("MAGISK_VER_CODE").is_empty()
        || Path::new("/data/adb/magisk").is_dir()
    {
        mode = "magisk".into();
        mgr = "magisk".into();
        persist = "1".into();
        reason = "magisk_present".into();
    } else if own_uid() == 0 {
        mode = "jailbreak".into();
        persist = "0".into();
        reason = "root_without_manager".into();
    }
    if official.is_empty() {
        if choice == "permanent" {
            if mode == "jailbreak" {
                mode = "lkm".into();
            }
            if mode == "unknown" {
                mode = "persistent".into();
            }
            persist = "1".into();
            reason = "user_choice_permanent".into();
        } else if choice == "temporary" {
            mode = "jailbreak".into();
            persist = "0".into();
            reason = "user_choice_temporary".into();
        }
    }
    let rm = RootMode {
        mode,
        manager: mgr,
        persistent: persist,
        reason,
        official,
        choice,
    };
    if !boot.is_empty() && rm.mode != "unknown" {
        let _ = ensure_data_dir(data);
        let body = format!(
            "boot_id={}\nroot_mode={}\nroot_manager={}\nroot_persistent={}\nroot_mode_reason={}\nroot_boot_locked=not_used\nroot_official_mode={}\nroot_user_choice={}\nroot_info_v=5\n",
            boot, rm.mode, rm.manager, rm.persistent, rm.reason, rm.official, rm.choice
        );
        let _ = write_atomic(&data.join("run/root_mode.state"), body.as_bytes());
    }
    rm
}

/// root 管理器粗判（customize-impl ROOT_MGR 口径）。
fn root_manager() -> &'static str {
    if env_str("KSU") == "true" {
        "kernelsu"
    } else if env_str("APATCH") == "true" {
        "apatch"
    } else if !env_str("MAGISK_VER_CODE").is_empty() || !env_str("MAGISK_VER").is_empty() {
        "magisk"
    } else if Path::new("/data/adb/ksu").is_dir() {
        "kernelsu"
    } else if Path::new("/data/adb/apatch").is_dir() {
        "apatch"
    } else if crate::util::look_path("magisk").is_some() {
        "magisk"
    } else {
        "unknown"
    }
}

// ================= migrate（migrate.sh） =================

fn migrate_log(new_data: &Path, msg: &str) {
    crate::paths::ensure_layout(new_data);
    let log = new_data.join("log/migrate.log");
    if file_size(&log) >= 262144 {
        let _ = std::fs::rename(
            new_data.join("log/migrate.log.2"),
            new_data.join("log/migrate.log.3"),
        );
        let _ = std::fs::rename(
            new_data.join("log/migrate.log.1"),
            new_data.join("log/migrate.log.2"),
        );
        let _ = std::fs::rename(&log, new_data.join("log/migrate.log.1"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
    {
        let _ = writeln!(f, "{} migrate(r30): {}", now_str(), msg);
    }
}

/// 限量抢救小文件：源 >1MiB 放弃，目标非空不覆盖，tmp+mv 落盘。
fn mig_salvage(src: &Path, dst: &Path, new_data: &Path, count: &mut usize) {
    if !src.is_file() || is_nonempty_file(dst) {
        return;
    }
    let sz = file_size(src);
    if sz > 1048576 {
        migrate_log(
            new_data,
            &format!(
                "放弃过大的旧文件 {}（{} 字节），用种子",
                src.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                sz
            ),
        );
        return;
    }
    crate::paths::ensure_parent(dst);
    let tmp = PathBuf::from(format!(
        "{}.mig.{}",
        dst.display(),
        crate::sys::getpid_safe()
    ));
    let ok = std::fs::copy(src, &tmp).is_ok()
        && is_nonempty_file(&tmp)
        && std::fs::rename(&tmp, dst).is_ok();
    if ok {
        *count += 1;
    }
    let _ = std::fs::remove_file(&tmp);
}

/// 旧目录放弃：软链只删链；路径护栏外保留；改名后后台删除不卡。
fn mig_abandon_old(old: &Path, new_data: &Path) {
    if old.is_symlink() {
        let _ = std::fs::remove_file(old);
        return;
    }
    if !old.is_dir() || old == new_data {
        return;
    }
    let s = old.to_string_lossy().into_owned();
    let allowed = s == OLD_DATA_DIR
        || s.ends_with("/nora_adblock_old")
        || s.ends_with("/old_data")
        || s.ends_with("/old");
    if !allowed {
        migrate_log(new_data, &format!("path guard, old dir kept: {s}"));
        return;
    }
    let trash = PathBuf::from(format!("{}.delete.{}", s, crate::sys::getpid_safe()));
    if std::fs::rename(old, &trash).is_ok() {
        bg_remove_dir(&trash);
        migrate_log(new_data, "旧目录已移除（后台删除，不卡安装）");
    } else {
        bg_remove_dir(old);
        migrate_log(new_data, "旧目录后台删除中（不卡安装）");
    }
}

fn migrate_data(new_data: &Path, old: &Path, legacy_moddir: &Path) -> i32 {
    if !ensure_data_dir(new_data) {
        return 0;
    }
    let mut n = 0usize;
    migrate_log(new_data, "旧数据处理：只保留小配置，名单云端下载");
    crate::paths::migrate_layout(new_data);
    for mk in MIGRATION_MARKERS {
        if crate::paths::data_path(new_data, mk).exists() {
            continue;
        }
        if crate::paths::existing_data_path(old, mk).is_file()
            || crate::paths::existing_data_path(&legacy_moddir.join("data"), mk).is_file()
        {
            if std::fs::write(crate::paths::data_path(new_data, mk), b"").is_ok() {
                n += 1;
            }
        }
    }
    for f in [
        "config",
        "user_blocklist.txt",
        "user_whitelist.txt",
        "safety_whitelist.txt",
        "doh_hosts.txt",
        "doh_nets.txt",
        "rule_sources.txt",
        ".night_ip.state",
        ".night_ip.override",
        "app_rules.tsv",
        "app_labels.tsv",
        "app_domains.tsv",
        "app_allow_domains.txt",
        "app_allow_sync.tsv",
        "blocked_stats",
        "block_observe.tsv",
        "hour_stats.tsv",
        "root_mode.user",
        "temp_allow.tsv",
        "custom_sources.txt",
        "learnai.tsv",
        "ipcache.tsv",
        "ipverdict_learn.tsv",
    ] {
        // r222: 旧源新旧布局都认, 目标一律新布局
        mig_salvage(
            &crate::paths::existing_data_path(old, f),
            &crate::paths::data_path(new_data, f),
            new_data,
            &mut n,
        );
        mig_salvage(
            &crate::paths::existing_data_path(&legacy_moddir.join("data"), f),
            &crate::paths::data_path(new_data, f),
            new_data,
            &mut n,
        );
    }
    mig_abandon_old(old, new_data);
    chmod(new_data, 0o755);
    migrate_log(
        new_data,
        &format!(
            "done salvaged={} -> {} (cloud lists via download, seed fallback)",
            n,
            new_data.display()
        ),
    );
    0
}

/// migrate 入口：只抢救小配置/用户名单，云名单靠下载+种子兜底。
pub fn migrate_cmd() -> i32 {
    let new_data = env_path("NORA_DATA_DIR")
        .or_else(|| env_path("NORA_ADBLOCK_DIR"))
        .unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR).join("data"));
    let old = env_path("NORA_OLD_DATA_DIR").unwrap_or_else(|| PathBuf::from(OLD_DATA_DIR));
    let legacy = env_path("NORA_LEGACY_MODULE_DIR").unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR));
    migrate_data(&new_data, &old, &legacy)
}

// ================= install（customize.sh 保留段 + customize-impl 本体） =================

struct Installer {
    data: PathBuf,
}
impl Installer {
    fn ui(&self, msg: &str) {
        ui_print(msg);
    }
    fn ilog(&self, msg: &str) {
        crate::paths::ensure_parent(&self.data.join("log/install.log"));
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.data.join("log/install.log"))
        {
            let _ = writeln!(f, "{msg}");
        }
    }
}

/// recovery ui_print 协议 fd：仅当明确不在 BOOTMODE 且 OUTFD 是
/// 真管道 fd（>2）时才用。管理器（KSU/Magisk app）安装时 stdout
/// 原样显示在安装日志里，而 BOOTMODE 未必以 "true" 传入子进程
/// （r153 实机截图：每行带字面 "ui_print " 前缀 + 空 ui_print 行，
/// 即 BOOTMODE!="true" 且 OUTFD 非空时旧逻辑误走协议）。所以默认
/// 一律打 msg 本身，只有 recovery 明确 BOOTMODE=false 才加前缀；
/// OUTFD=0/1/2 是标准流，同样按普通输出处理。
fn ui_print_protocol_fd(bootmode: &str, outfd: &str) -> Option<i32> {
    if bootmode.trim() != "false" {
        return None;
    }
    match outfd.trim().parse::<i32>() {
        Ok(fd) if fd > 2 => Some(fd),
        _ => None,
    }
}

/// ui_print：管理器/普通场景打 stdout 本身；recovery 才写
/// "ui_print {msg}" 协议到 OUTFD 管道。
fn ui_print(msg: &str) {
    if let Some(fd) = ui_print_protocol_fd(&env_str("BOOTMODE"), &env_str("OUTFD")) {
        let line = format!("ui_print {msg}\nui_print\n");
        unsafe {
            crate::sys::write(fd, line.as_ptr(), line.len());
        }
    } else {
        println!("{msg}");
        let _ = std::io::stdout().flush();
    }
}

/// customize.sh 保留段（--keep-only）：前台同步复制，零 spawn。
/// 配置只在 .rust_config_v1 已存在时保留（r113，档位/主题不丢）；
/// 云名单不保留，开机 service 首启 impl + 云端自动下载。
fn install_keep_only(modpath: &Path, formal: &Path) -> i32 {
    let rc = install_keep_only_quiet(modpath, formal);
    ui_print("- 安装完成：临时 root 请选软重启、永久 root 请重启");
    rc
}
fn install_keep_only_quiet(modpath: &Path, formal: &Path) -> i32 {
    let old_data = formal.join("data");
    if old_data.is_dir() {
        let new_data = modpath.join("data");
        if ensure_data_dir(&new_data) {
            for keep in KEEP_FILES {
                // r222: 旧源新旧布局都认, 目标新布局
                let src = crate::paths::existing_data_path(&old_data, keep);
                let dst = crate::paths::data_path(&new_data, keep);
                if src.is_file() && src != dst {
                    let _ = copy_file(&src, &dst);
                }
            }
            // r136 云名单保留（同 vc 重刷 impl 跳过时守护不空跑），只拷非空
            // r191: IP 缓存必须在 customize 阶段拷进 staging。
            // r183 只在首启 impl 抢救, 但 KSU 重启已用 staging
            // 整目录替换正式模块, impl 时旧缓存早没了——每刷
            // 一版 IP 清单塌到字面种子 1009 条重建 (诊断
            // 2148: cache 12358->3872, applied 4372->1941)。
            // ipverdict/captive/app_allow 同理跨升级保留
            // (各自带 TTL/并集合并, 陈旧条目自清)。
            for keep in ["blocklist.txt", "whitelist.txt", "block_wildcard.txt",
                "allow_wildcard.txt", "doh_hosts.txt", "doh_nets.txt", ".cloud_fp",
                ".cloud_fp_block.txt", ".cloud_fp_allow.txt", ".cloud_fp_block.wild",
                ".cloud_fp_allow.wild", "cloud_status.txt", "counts.env",
                "ipcache.tsv", "ipblock.list", "ipblock.state",
                "ipverdict_learn.tsv", "learnai.tsv", "captive_ips.txt",
                "app_allow_domains.txt", "app_allow_sync.tsv",
                // r222 补齐: 临时放行/自定义源/订阅源/安全白/AI 统计不丢
                "temp_allow.tsv", "custom_sources.txt", "rule_sources.txt",
                "safety_whitelist.txt", "learnai.stats"] {
                let src = crate::paths::existing_data_path(&old_data, keep);
                let dst = crate::paths::data_path(&new_data, keep);
                if is_nonempty_file(&src) && src != dst {
                    let _ = copy_file(&src, &dst);
                }
            }
            // r222: 日志跨升级保留 (旧顶层 + 旧 log/ -> 新 log/)
            for src_dir in [old_data.clone(), old_data.join("log")] {
                if let Ok(rd) = std::fs::read_dir(&src_dir) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if crate::paths::sub_for(&name) == Some("log") && e.path().is_file() {
                            let dst = new_data.join("log").join(&name);
                            if e.path() != dst && !dst.exists() {
                                let _ = copy_file(&e.path(), &dst);
                            }
                        }
                    }
                }
            }
            let old_cfg = old_data.join("config");
            if crate::paths::existing_data_path(&old_data, ".rust_config_v1").is_file()
                && is_nonempty_file(&old_cfg)
                && old_cfg != new_data.join("config")
            {
                let _ = copy_file(&old_cfg, &new_data.join("config"));
                ui_print("- 已保留配置与用户名单（云规则开机自动下载）");
            } else {
                ui_print("- 已保留用户名单（旧配置已清理，换 Rust 配置；云规则开机自动下载）");
            }
        }
    }
    0
}

/// r148 customize 本体全 Rust：保留配置/名单 + 临时 root 装完
/// 直接前台调用 ksud soft-reboot（r145 她令，不等待不 waiter）。
/// 判定口径同 r144 shell：官方 RUNTIME_MODE 明确时以它为准，
/// 残留 KSU_LATE_LOAD 不覆盖 permanent；同 boot 落盘 permanent
/// 压过残留 env。永久 root/判不出不调用。
pub fn customize_install_cmd(args: &[String]) -> i32 {
    let modpath = args.first().map(PathBuf::from)
        .or_else(|| env_path("MODPATH"))
        .or_else(|| env_path("NORA_MODDIR"));
    let Some(modpath) = modpath else {
        ui_print("- nora-adblockd installing");
        ui_print("- done: reboot to apply");
        return 0;
    };
    let modpath = absolutize(modpath);
    let formal = env_path("NORA_LEGACY_MODULE_DIR")
        .unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR));
    ui_print("- nora-adblockd installing");
    // 二进制落位（customize.sh 已 chmod/cp，这里再兜一遍）
    for b in ["nora-adblockd-arm64", "nora-ipblock-arm64", "ipset-arm64"] {
        let p = modpath.join("bin").join(b);
        if p.is_file() { chmod755(&p); }
    }
    let bin_src = modpath.join("bin/nora-adblockd-arm64");
    if bin_src.is_file() {
        let dst = modpath.join("nora-adblockd");
        let _ = copy_file(&bin_src, &dst);
        chmod755(&dst);
        // r181: 根目录副本是 service/post-fs-data 优先执行的,
        // formal/temproot 两轨的旧副本不更新就会绕过新版门控。
        // staging 安装时把新二进制同步到两轨根目录与 bin/。
        for track in [formal.clone(), PathBuf::from(TEMPROOT_DEST)] {
            if track.is_dir() && track != modpath {
                for rel in ["nora-adblockd", "bin/nora-adblockd-arm64"] {
                    let dst = track.join(rel);
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = copy_file(&bin_src, &dst);
                    chmod755(&dst);
                }
            }
        }
    }
    let _ = install_keep_only_quiet(&modpath, &formal);
    // r222: staging data 旧顶层残留 (包内标记等) 搬进子目录
    let _ = crate::paths::migrate_layout(&modpath.join("data"));
    // root 模式判定
    let mut mode = match env_str("KSU_RUNTIME_MODE").as_str() {
        "late-load" => "late-load",
        "built-in" | "lkm" => "permanent",
        _ => "",
    }.to_string();
    if mode.is_empty() && env_str("KSU_LATE_LOAD") == "1" {
        mode = "late-load".into();
    }
    let boot = boot_id();
    if !boot.is_empty() {
        let cur = read_lossy(&crate::paths::existing_data_path(&formal.join("data"), ".ksu_runtime")).unwrap_or_default();
        if kv_first(&cur, "boot_id") == boot {
            match kv_first(&cur, "mode").as_str() {
                "built-in" | "lkm" => mode = "permanent".into(),
                "late-load" if mode.is_empty() => mode = "late-load".into(),
                _ => {}
            }
        }
    }
    let staging = modpath.to_string_lossy().ends_with("/modules_update/nora_adblock");
    if mode == "late-load" && staging {
        // r181: 软重启前先停旧代看护/守护并清 iptables 风暴,
        // 软重启不清原生进程, 不停旧代码会继续无门控 spawn。
        crate::ipt::kill_stale_generations(false);
        crate::ipt::reap_orphan_iptables();
        ui_print("- temp root: ksud soft-reboot now");
        let data = modpath.join("data");
        let _ = ensure_data_dir(&data);
        let log = data.join("log/.auto-soft-reboot.log");
        let append = |line: &str| {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&log) {
                let _ = writeln!(f, "{line}");
            }
        };
        append(&format!("direct soft-reboot {}", now()));
        let mut rc = 1;
        for k in ["/data/adb/ksud", "/data/adb/ksu/bin/ksud"] {
            if is_exec(Path::new(k)) {
                rc = std::process::Command::new(k).arg("soft-reboot")
                    .stdin(std::process::Stdio::null())
                    .status().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
                append(&format!("ksud={k} rc={rc}"));
                if rc == 0 { break; }
            }
        }
        if rc != 0 {
            if let Some(k) = crate::util::look_path("ksud") {
                rc = std::process::Command::new(&k).arg("soft-reboot")
                    .stdin(std::process::Stdio::null())
                    .status().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
                append(&format!("ksud=PATH rc={rc}"));
            }
        }
        if rc != 0 { ui_print("- soft-reboot failed, tap Action"); }
    } else if mode == "late-load" {
        ui_print("- done: soft-reboot for temp root");
    } else {
        ui_print("- done: reboot to apply");
    }
    0
}
fn chmod755(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
    }
}

/// ELF 校验：EI_CLASS=2（ELF64）+ e_machine（偏移 18 小端）。
fn elf_machine(p: &Path) -> Option<(u8, u16)> {
    let b = std::fs::read(p).ok()?;
    if b.len() < 20 || &b[0..4] != b"\x7fELF" {
        return None;
    }
    Some((b[4], u16::from_le_bytes([b[18], b[19]])))
}
fn version_like(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('.').collect();
    parts.len() >= 3
        && parts[..3].iter().all(|p| {
            !p.is_empty()
                && p.chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
        })
}
fn permission_like(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("permission")
        || l.contains("denied")
        || l.contains("permitted")
        || s.trim().is_empty()
}

/// 行合并（safety/doh_hosts/doh_nets 同口径）：包内非注释行、现有
/// 文件缺失的追加到末尾，用户行保留不删；规范化剥 CR/空白/小写/
/// 尾点。返回补齐行数，None=落盘失败。
fn merge_missing_lines(seed: &[u8], dst: &Path, header: &str) -> Option<usize> {
    let norm = |s: &str| -> String {
        let t = s.trim_end_matches('\r').trim().to_ascii_lowercase();
        t.strip_suffix('.').unwrap_or(&t).to_string()
    };
    let cur = std::fs::read(dst).ok()?;
    let cur_text = String::from_utf8_lossy(&cur).into_owned();
    let have: HashSet<String> = cur_text.lines().map(&norm).collect();
    let seed_text = String::from_utf8_lossy(seed).into_owned();
    let mut seen: HashSet<String> = HashSet::new();
    let mut missing: Vec<String> = Vec::new();
    for line in seed_text.lines() {
        let n = norm(line);
        if n.is_empty() || n.starts_with('#') || have.contains(&n) || !seen.insert(n.clone()) {
            continue;
        }
        missing.push(n);
    }
    if missing.is_empty() {
        return Some(0);
    }
    let mut out = cur_text;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(header);
    out.push('\n');
    for m in &missing {
        out.push_str(m);
        out.push('\n');
    }
    if write_atomic(dst, out.as_bytes()) {
        Some(missing.len())
    } else {
        None
    }
}

/// config 合并（shell 口径）：规范化（剥 CR、重复键末行胜、删
/// CAPTURE）、补缺失种子键（DOT/DOH 老用户只补 0 不静默开）、
/// IPBLK_MODE 单一来源派生对齐（旧 config 无 IPBLK_MODE 时以旧
/// QUIC_MODE/QUIC_FILTER 为准不降档）。已有键原值一律不动。
/// 返回新增键名列表；None=落盘失败保留原文件。
fn merge_config(data: &Path, seed_config: &[u8]) -> Option<Vec<String>> {
    let cfg_path = data.join("config");
    let body = std::fs::read(&cfg_path).ok()?;
    let text = String::from_utf8_lossy(&body).into_owned();
    let pre_mode = cfg_value(&cfg_path, "IPBLK_MODE");
    let pre_quic = cfg_value(&cfg_path, "QUIC_MODE");
    let pre_qf = cfg_value(&cfg_path, "QUIC_FILTER");
    // 规范化：记每键末行号，只输出未被覆盖行
    let lines: Vec<&str> = text.lines().collect();
    let mut last: HashMap<String, usize> = HashMap::new();
    for (i, line) in lines.iter().enumerate() {
        let l = line.trim_end_matches('\r');
        if let Some(eq) = l.find('=') {
            let k = &l[..eq];
            if !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && k != "CAPTURE"
            {
                last.insert(k.to_string(), i);
            }
        }
    }
    let mut out_lines: Vec<String> = Vec::new();
    let mut have: HashSet<String> = HashSet::new();
    for (i, line) in lines.iter().enumerate() {
        let l = line.trim_end_matches('\r');
        if l.starts_with("CAPTURE=") {
            continue;
        }
        if let Some(eq) = l.find('=') {
            let k = &l[..eq];
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                if last.get(k) != Some(&i) {
                    continue;
                }
                have.insert(k.to_string());
            }
        }
        out_lines.push(l.to_string());
    }
    if out_lines.is_empty() {
        return None;
    }
    let mut added: Vec<String> = Vec::new();
    let seed_text = String::from_utf8_lossy(seed_config).into_owned();
    for raw in seed_text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let k = &line[..eq];
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        if !have.contains(k) {
            if k == "DOT_FILTER" || k == "DOH_FILTER" {
                out_lines.push(format!("{k}=0"));
            } else {
                out_lines.push(line.to_string());
            }
            have.insert(k.to_string());
            added.push(k.to_string());
        }
    }
    if !have.contains("IPBLK_MODE") {
        out_lines.push("IPBLK_MODE=1".into());
        have.insert("IPBLK_MODE".into());
        added.push("IPBLK_MODE".into());
    }
    // 档位派生
    let cur_mode = {
        let mut v = String::new();
        for l in &out_lines {
            if let Some(rest) = l.strip_prefix("IPBLK_MODE=") {
                v = trim_cfg(rest).to_string();
            }
        }
        v
    };
    let mut mode = cur_mode;
    if pre_mode.is_empty() {
        match pre_quic.as_str() {
            "0" | "1" | "2" => mode = pre_quic.clone(),
            _ => match pre_qf.as_str() {
                "0" | "1" => mode = pre_qf.clone(),
                _ => {}
            },
        }
    }
    let (mode, qf, ie) = match mode.as_str() {
        "0" => ("0", "0", "0"),
        "2" => ("2", "1", "1"),
        _ => ("1", "1", "0"),
    };
    let derived: [(&str, &str); 4] = [
        ("IPBLK_MODE", mode),
        ("QUIC_MODE", mode),
        ("QUIC_FILTER", qf),
        ("IPBLOCK_ENABLE", ie),
    ];
    let mut seen_derived: HashSet<&str> = HashSet::new();
    let mut final_lines: Vec<String> = Vec::new();
    for l in out_lines {
        let mut replaced = false;
        for (k, v) in &derived {
            if l.starts_with(&format!("{k}=")) {
                if seen_derived.insert(k) {
                    final_lines.push(format!("{k}={v}"));
                }
                replaced = true;
                break;
            }
        }
        if !replaced {
            final_lines.push(l);
        }
    }
    for (k, v) in &derived {
        if !seen_derived.contains(k) {
            final_lines.push(format!("{k}={v}"));
            if !added.iter().any(|a| a == k) {
                added.push(k.to_string());
            }
        }
    }
    let body = final_lines.join("\n") + "\n";
    if write_atomic(&cfg_path, body.as_bytes()) {
        Some(added)
    } else {
        None
    }
}

/// 一次性默认迁移（r27/r13/fix55）：只改旧默认值本身，手改值不动，
/// 标记防重复。返回是否动了 config。
fn one_time_migrations(inst: &Installer) {
    let cfg = inst.data.join("config");
    if !cfg.is_file() {
        return;
    }
    let apply = |marker: &str, pairs: &[(&str, &str)], log: &str, merge_log: &str| {
        if crate::paths::existing_data_path(&inst.data, marker).is_file() {
            return;
        }
        if let Some(text) = read_lossy(&cfg) {
            let mut changed = false;
            let out: Vec<String> = text
                .lines()
                .map(|l| {
                    for (from, to) in pairs {
                        if trim_cfg(l) == *from {
                            changed = true;
                            return to.to_string();
                        }
                    }
                    l.trim_end_matches('\r').to_string()
                })
                .collect();
            if changed && write_atomic(&cfg, (out.join("\n") + "\n").as_bytes()) {
                inst.ilog(log);
                append_line(
                    &inst.data.join("log/config.merge.log"),
                    &format!("{} {}", now_str(), merge_log),
                );
            }
        }
        let _ = std::fs::write(crate::paths::data_path(&inst.data, marker), b"");
    };
    // r27: DNS_CAPTURE_ROOT 一次性置 1（缺键也补）
    if !inst.data.join("run/.r27_dns_capture_migrated").is_file() {
        if cfg_value(&cfg, "DNS_CAPTURE_ROOT") != "1" {
            if let Some(text) = read_lossy(&cfg) {
                let mut found = false;
                let mut out: Vec<String> = text
                    .lines()
                    .map(|l| {
                        if l.starts_with("DNS_CAPTURE_ROOT=") {
                            found = true;
                            "DNS_CAPTURE_ROOT=1".to_string()
                        } else {
                            l.trim_end_matches('\r').to_string()
                        }
                    })
                    .collect();
                if !found {
                    out.push("DNS_CAPTURE_ROOT=1".into());
                }
                if write_atomic(&cfg, (out.join("\n") + "\n").as_bytes()) {
                    inst.ilog(
                        "- DNS 捕获已默认开（应用 DNS 全量判定，Box 标记流量豁免）；面板可关",
                    );
                    append_line(
                        &inst.data.join("log/config.merge.log"),
                        &format!("{} r27 migrate: DNS_CAPTURE_ROOT=1 (one-time)", now_str()),
                    );
                } else {
                    inst.ui("! DNS 捕获迁移落盘失败，保留原配置；可在面板手动开");
                }
            }
        }
        let _ = std::fs::write(inst.data.join("run/.r27_dns_capture_migrated"), b"");
    }
    apply(
        ".r13_ip_defaults_migrated",
        &[
            ("IPBLOCK_INTERVAL_H=6", "IPBLOCK_INTERVAL_H=2"),
            ("IPBLOCK_CONCURRENCY=96", "IPBLOCK_CONCURRENCY=64"),
        ],
        "- IP 层默认已更新（刷新间隔 2 小时、解析并发 64；手改过的值不动）",
        "r13 migrate: IPBLOCK_INTERVAL_H 6->2 / CONCURRENCY 96->64 (old defaults only)",
    );
    apply(
        ".fix55_defaults_migrated",
        &[
            ("IPBLOCK_TTL_MIN=3600", "IPBLOCK_TTL_MIN=900"),
            ("IPBLOCK_ALLOW_MAX=3000", "IPBLOCK_ALLOW_MAX=6000"),
            ("CLOUD_INTERVAL_HOURS=24", "CLOUD_INTERVAL_HOURS=12"),
        ],
        "- 默认已更新（IP 缓存 TTL 900 秒、放行基数 6000、云端规则 12 小时一查；手改过的值不动）",
        "fix55 migrate: TTL_MIN 3600->900 / ALLOW_MAX 3000->6000 / CLOUD_INTERVAL_HOURS 24->12 (old defaults only)",
    );
}
fn append_line(p: &Path, line: &str) {
    crate::paths::ensure_parent(p);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
    {
        let _ = writeln!(f, "{line}");
    }
}
/// config.merge.log 256KB 轮转（留 .1/.2/.3）。
fn merge_log_gate(data: &Path) {
    if file_size(&data.join("log/config.merge.log")) < 262144 {
        return;
    }
    let _ = std::fs::rename(
        data.join("log/config.merge.log.2"),
        data.join("log/config.merge.log.3"),
    );
    let _ = std::fs::rename(
        data.join("log/config.merge.log.1"),
        data.join("log/config.merge.log.2"),
    );
    let _ = std::fs::rename(
        data.join("log/config.merge.log"),
        data.join("log/config.merge.log.1"),
    );
}

struct InstallOpts {
    modpath: PathBuf,
    data: Option<PathBuf>,
    formal: PathBuf,
    old_data: PathBuf,
    arch: String,
    #[cfg(test)]
    skip_exec_check: bool,
}

/// 安装本体（customize-impl.sh）：先校验后动 data/标记，坏包 abort
/// 时旧模块原样未动；配置/名单保留口径见文件头铁律。
fn install_impl(opts: &InstallOpts) -> i32 {
    let modpath = &opts.modpath;
    let formal = &opts.formal;
    let abort = |msg: &str| -> i32 {
        ui_print(msg);
        1
    };
    // ---- 包校验（前置，零副作用除包内源文件执行位）----
    let mut arch = opts.arch.clone();
    if arch.is_empty() {
        arch = env_str("ARCH");
    }
    if arch.is_empty() {
        let (_, out) = run_bounded(
            &["getprop".into(), "ro.product.cpu.abi".into()],
            5,
            &[],
            true,
        );
        arch = out.lines().next().unwrap_or("").trim().to_string();
    }
    if !(arch.starts_with("arm64") || arch == "aarch64") {
        return abort(&format!("不支持的架构（当前: {arch}；本包只带 arm64）"));
    }
    let src_bin = modpath.join("bin/nora-adblockd-arm64");
    // impl 重跑时 bin/ 已被上次安装清掉、根目录二进制在：认它为源。
    let src_bin = if src_bin.is_file() {
        src_bin
    } else {
        modpath.join("nora-adblockd")
    };
    if !src_bin.is_file() {
        return abort("缺少 arm64 二进制（包损坏：bin/nora-adblockd-arm64）");
    }
    match elf_machine(&src_bin) {
        Some((2, 183)) => {}
        Some((cls, mach)) => {
            if cls != 2 {
                return abort(&format!("二进制不是 ELF64（EI_CLASS={cls}，包损坏？）"));
            }
            return abort(&format!(
                "二进制架构与设备不符（e_machine={mach}，期望 183 / arm64，包损坏？）"
            ));
        }
        None => return abort("二进制不是 ELF（包损坏？）"),
    }
    let sz = file_size(&src_bin);
    if sz < 1_000_000 {
        return abort(&format!("二进制只有 {sz} 字节，明显截断（包损坏）"));
    }
    if !bin_supports(&src_bin, "parse-rules") {
        return abort("二进制不含 parse-rules（包损坏？）");
    }
    let prop_text = read_lossy(&modpath.join("module.prop")).unwrap_or_default();
    let module_version = kv_first(&prop_text, "version").trim().to_string();
    if module_version.is_empty() {
        return abort("module.prop 缺少 version（包损坏？）");
    }
    let module_vc = kv_first(&prop_text, "versionCode").trim().to_string();
    for vf in SEED_FILES {
        if !modpath.join("data").join(vf).is_file() {
            return abort(&format!("包内缺少 data/{vf}（包损坏）"));
        }
    }
    for vf in REQUIRED_SCRIPTS {
        if !modpath.join(vf).is_file() {
            return abort(&format!("包内缺少 {vf}（包损坏）"));
        }
    }
    chmod(&src_bin, 0o755);
    #[cfg(not(test))]
    let skip_exec = false;
    #[cfg(test)]
    let skip_exec = opts.skip_exec_check;
    if !skip_exec {
        let (rc, out) = run_bounded(
            &[src_bin.to_string_lossy().into_owned(), "--version".into()],
            5,
            &[],
            true,
        );
        let first = out.lines().next().unwrap_or("").trim().to_string();
        if !version_like(&first) {
            let why = if rc == 124 {
                "--version 5 秒超时".to_string()
            } else {
                first.clone()
            };
            if !permission_like(&why) {
                return abort(&format!(
                    "二进制无法执行 --version（{why}）；不是权限问题，拒绝安装"
                ));
            }
            // 权限/SELinux/noexec 类：静态兜底在后面
        }
    }

    // ---- 数据目录与日志 ----
    let data = opts
        .data
        .clone()
        .or_else(|| env_path("NORA_DATA_DIR"))
        .or_else(|| env_path("NORA_ADBLOCK_DIR"))
        .unwrap_or_else(|| modpath.join("data"));
    if !ensure_data_dir(&data) {
        return abort(&format!("无法创建数据目录 {}", data.display()));
    }
    let inst = Installer { data: data.clone() };
    let _ = std::fs::write(data.join("log/install.log"), b"");
    inst.ui("- nora-adblockd 安装中…");
    inst.ilog(&format!("install start versionCode={module_vc}"));
    let staging = is_staging(modpath);
    let formal_data = formal.join("data");
    // 首装/升级判定：旧模块 config/名单/.installed-vc 任一在即升级
    let is_upgrade = formal_data.join("config").is_file()
        || is_nonempty_file(&crate::paths::existing_data_path(&formal_data, "blocklist.txt"))
        || crate::paths::existing_data_path(&formal_data, ".installed-vc").is_file()
        || crate::paths::existing_data_path(&data, ".installed-vc").is_file()
        || is_nonempty_file(&crate::paths::existing_data_path(&data, "blocklist.txt"));
    // 一次性迁移标记 + root 选择随升级保留（只补缺失）
    for mk in MIGRATION_MARKERS.iter().chain(["root_mode.user"].iter()) {
        if crate::paths::data_path(&data, mk).exists() {
            continue;
        }
        for src in [
            crate::paths::existing_data_path(&formal_data, mk),
            crate::paths::existing_data_path(&opts.old_data, mk),
        ] {
            if src.is_file() && src != crate::paths::data_path(&data, mk) {
                if copy_file(&src, &crate::paths::data_path(&data, mk)) {
                    inst.ilog(&format!("keep migration marker {mk}"));
                }
                break;
            }
        }
    }
    // 原地安装落维护标志防看护竞争；staging 不落（旧轨保持拦截）
    if !staging {
        let flag = format!("{} {}\n", now(), crate::sys::getpid_safe());
        let _ = std::fs::write(data.join("run/.maintain-stop"), &flag);
        if formal.join("module.prop").is_file() && ensure_data_dir(&formal_data) {
            let _ = std::fs::write(formal_data.join("run/.maintain-stop"), &flag);
        }
    }
    for p in [
        modpath.join("remove"),
        modpath.join("disable"),
        formal.join("remove"),
        formal.join("disable"),
    ] {
        let _ = std::fs::remove_file(p);
    }

    // ---- 种子快照 + 旧云名单/config 抢救（内存，清理前）----
    let mut seeds: HashMap<String, Vec<u8>> = HashMap::new();
    for sf in SEED_FILES {
        if let Ok(b) = std::fs::read(modpath.join("data").join(sf)) {
            seeds.insert(sf.to_string(), b);
        }
    }
    // .rust_config_v1 已存在（DATA 或旧模块）时 config 原样抢救：
    // 种子清理会删 DATA/config，迁移来源又可能已不在，内存副本
    // 是档位/主题不丢的最后一道（任务铁律）。
    let rust_cfg = crate::paths::existing_data_path(&data, ".rust_config_v1").is_file()
        || crate::paths::existing_data_path(&formal_data, ".rust_config_v1").is_file();
    let preserved_config: Option<Vec<u8>> = if rust_cfg {
        [data.join("config"), formal_data.join("config")]
            .iter()
            .find(|p| is_nonempty_file(p))
            .and_then(|p| std::fs::read(p).ok())
    } else {
        None
    };
    // 用户文件同理抢救（缺失才放回，不覆盖迁移带回的）
    let mut preserved_user: HashMap<String, Vec<u8>> = HashMap::new();
    // r183: IP 缓存跨升级保留。旧版不抢救 ipcache.tsv/
    // ipblock.list/ipblock.state, KSU 换模块目录后 restore
    // 只剩字面 IP 种子 1009 条, 刷新+灌装分钟级, 自检报
    // 清单塌陷 (诊断 2009; 1954 时 list=7390 applied=7083)。
    for uf in ["ipcache.tsv", "ipblock.list", "ipblock.state", "ipverdict_learn.tsv", "learnai.tsv", "captive_ips.txt", "app_allow_domains.txt", "app_allow_sync.tsv"] {
        let mut best: Option<(PathBuf, u64)> = None;
        for src in [
            crate::paths::existing_data_path(&data, uf),
            crate::paths::existing_data_path(&formal_data, uf),
        ] {
            if let Ok(m) = std::fs::metadata(&src) {
                if m.is_file() && m.len() > 0 && best.as_ref().map(|(_, n)| m.len() > *n).unwrap_or(true) {
                    best = Some((src, m.len()));
                }
            }
        }
        if let Some((src, _)) = best {
            if let Ok(b) = std::fs::read(&src) {
                preserved_user.insert(uf.to_string(), b);
            }
        }
    }
    for uf in [
        "user_blocklist.txt",
        "user_whitelist.txt",
        "app_rules.tsv",
        "app_domains.tsv",
        "root_mode.user",
        ".installed-vc",
        ".rust_config_v1",
    ] {
        let p = crate::paths::existing_data_path(&data, uf);
        if p.is_file() {
            if let Ok(b) = std::fs::read(&p) {
                preserved_user.insert(uf.to_string(), b);
            }
        }
    }
    // 旧云名单够量才保留（下载失败继续生效，不留 .bak）
    let mut keep_lists: HashMap<String, Vec<u8>> = HashMap::new();
    let mut keep_failed: HashSet<String> = HashSet::new();
    let mut keep_msgs: Vec<String> = Vec::new();
    for lf in [
        "blocklist.txt",
        "whitelist.txt",
        "block_wildcard.txt",
        "allow_wildcard.txt",
    ] {
        let min = match lf {
            "blocklist.txt" => 1000,
            "whitelist.txt" => 20,
            _ => 5,
        };
        let mut best: Option<(PathBuf, usize)> = None;
        for src in [
            crate::paths::existing_data_path(&formal_data, lf),
            crate::paths::existing_data_path(&data, lf),
        ] {
            if src.is_file() {
                let n = count_lines(&src);
                if best.as_ref().map(|(_, bn)| n > *bn).unwrap_or(true) {
                    best = Some((src, n));
                }
            }
        }
        if let Some((src, n)) = best {
            if n >= min {
                match std::fs::read(&src) {
                    Ok(b) if count_lines_bytes(&b) == n => {
                        keep_msgs.push(format!("{lf} {n} 行"));
                        inst.ilog(&format!("keep {lf} {n}"));
                        keep_lists.insert(lf.to_string(), b);
                    }
                    _ => {
                        inst.ui(&format!(
                            "! 旧名单 {lf} 抢救复制失败（空间/权限），将保留原文件不清理"
                        ));
                        inst.ilog(&format!("keep {lf} FAILED src={}", src.display()));
                        if src == crate::paths::existing_data_path(&data, lf) {
                            keep_failed.insert(lf.to_string());
                        }
                    }
                }
            }
        }
    }
    if !keep_msgs.is_empty() {
        inst.ui(&format!("- 保留旧名单：{}", keep_msgs.join(" · ")));
    }
    // 清种子占位（DATA 与包内 data 同目录时才删，抢救失败的不删）
    if data == modpath.join("data") {
        for sf in SEED_FILES {
            if !keep_failed.contains(sf.rsplit('/').next().unwrap_or(sf)) {
                let _ = std::fs::remove_file(data.join(sf));
            }
        }
    }
    for (lf, body) in &keep_lists {
        let n = count_lines_bytes(body);
        let dst = crate::paths::data_path(&data, lf);
        if !(write_atomic(&dst, body) && count_lines(&dst) == n) {
            inst.ui(&format!(
                "! 旧名单 {lf} 放回失败，云端下载成功前可能只有种子占位"
            ));
            inst.ilog(&format!("restore keep {lf} FAILED"));
        }
        remove_glob(&data.join("lists"), &[&format!("{lf}.bak"), &format!("{lf}.guard.bak*")]);
        remove_glob(&data, &[&format!("{lf}.bak"), &format!("{lf}.guard.bak*")]);
    }

    // ---- 二进制落位（ipblock/ipset 可选，校验失败不中断）----
    let bin_dst = modpath.join("nora-adblockd");
    let place_optional = |name: &str, dst_name: &str, label: &str| -> bool {
        let src = modpath.join("bin").join(name);
        if !src.is_file() {
            // 重跑时 bin/ 已清、根目录副本在：视为已落位
            if modpath.join(dst_name).is_file() {
                return true;
            }
            inst.ui(&format!(
                "! 本包不含 arm64 {label}：IP 层降级 nft/iptables，不影响其它功能"
            ));
            return false;
        }
        if copy_atomic(&src, &modpath.join(dst_name)) {
            chmod(&modpath.join(dst_name), 0o755);
            match elf_machine(&modpath.join(dst_name)) {
                Some((2, 183)) => {
                    let _ = std::fs::remove_file(&src);
                    true
                }
                other => {
                    let (cls, mach) = other.unwrap_or((0, 0));
                    inst.ui(&format!(
                        "! {label} 校验失败（e_machine={mach} 期望 183，ELF class={cls}）：IP 拦截层不可用，DNS/SNI 主功能不受影响"
                    ));
                    let _ = std::fs::remove_file(modpath.join(dst_name));
                    false
                }
            }
        } else {
            inst.ui(&format!(
                "! {label} 复制失败（源文件保留在 bin/）：IP 拦截层不可用，DNS/SNI 主功能不受影响"
            ));
            false
        }
    };
    let ipb_ok = place_optional("nora-ipblock-arm64", "nora-ipblock", "nora-ipblock");
    let ipset_ok = place_optional("ipset-arm64", "ipset", "内置 ipset");
    if src_bin != bin_dst && !copy_atomic(&src_bin, &bin_dst) {
        return abort("复制 arm64 二进制失败");
    }
    let bin_dir = modpath.join("bin");
    if bin_dir.is_dir()
        && (ipb_ok || !bin_dir.join("nora-ipblock-arm64").is_file())
        && (ipset_ok || !bin_dir.join("ipset-arm64").is_file())
    {
        let _ = std::fs::remove_dir_all(&bin_dir);
    }
    chmod(&bin_dst, 0o755);
    // r222: 先把旧顶层搬进 lists/run/log, 再清无用类。
    let moved = crate::paths::migrate_layout(&data);
    if moved > 0 {
        inst.ilog(&format!("r222 data layout migrate: moved={moved}"));
    }
    // r221: 升级清存量无用文件 (薄壳/data 中间件), 配置名单学习不丢。
    let swept = crate::panel::sweep_useless(&data, modpath);
    if swept > 0 {
        inst.ilog(&format!("sweep useless r221: removed={swept}"));
    }
    for s in REQUIRED_SCRIPTS
        .iter()
        .chain(["customize.sh"].iter())
    {
        chmod(&modpath.join(s), 0o755);
    }
    chmod(&modpath.join("nora-ipblock"), 0o755);
    chmod(&modpath.join("ipset"), 0o755);
    // 执行位只看 mode 位（noexec 挂载上 access(X_OK) 也失败）
    let mode_bits = std::fs::metadata(&bin_dst)
        .map(|m| m.permissions().mode())
        .unwrap_or(0);
    if mode_bits & 0o111 == 0 {
        return abort("解压后 nora-adblockd 仍无执行位（chmod 755 失败）");
    }
    if crate::util::look_path("restorecon").is_some() {
        inst.ilog("- 修复文件标签…");
        let mut argv: Vec<String> = vec![
            "restorecon".into(),
            bin_dst.to_string_lossy().into_owned(),
            modpath.join("nora-ipblock").to_string_lossy().into_owned(),
            modpath.join("ipset").to_string_lossy().into_owned(),
        ];
        if let Ok(rd) = std::fs::read_dir(modpath) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().ends_with(".sh") {
                    argv.push(e.path().to_string_lossy().into_owned());
                }
            }
        }
        run_bounded(&argv, 10, &[], false);
    }
    // 落位后复验 + --version（版本文本不一致只提示不 abort）
    match elf_machine(&bin_dst) {
        Some((2, 183)) => {}
        Some((cls, mach)) => {
            if cls != 2 {
                return abort(&format!("二进制不是 ELF64（EI_CLASS={cls}，包损坏？）"));
            }
            return abort(&format!(
                "二进制架构与设备不符（e_machine={mach}，期望 183 / arm64，包损坏？）"
            ));
        }
        None => return abort("二进制不是 ELF（包损坏？）"),
    }
    if file_size(&bin_dst) < 1_000_000 {
        return abort(&format!(
            "二进制只有 {} 字节，明显截断（包损坏）",
            file_size(&bin_dst)
        ));
    }
    if !bin_supports(&bin_dst, "parse-rules") {
        return abort("二进制不含 parse-rules（包损坏？）");
    }
    if !skip_exec {
        let check_version = |inst: &Installer| -> (i32, String) {
            let (rc, out) = run_bounded(
                &[bin_dst.to_string_lossy().into_owned(), "--version".into()],
                5,
                &[],
                true,
            );
            let first = out.lines().next().unwrap_or("").trim().to_string();
            if version_like(&first) && first != module_version {
                inst.ui(&format!(
                    "! 提示：二进制版本 {first} 与 module.prop {module_version} 不同（不影响安装）"
                ));
            }
            (rc, first)
        };
        let (rc, first) = check_version(&inst);
        if !version_like(&first) {
            let why = if first.is_empty() {
                "无输出".to_string()
            } else {
                first.clone()
            };
            if permission_like(&why) {
                if crate::util::look_path("restorecon").is_some() {
                    run_bounded(
                        &[
                            "restorecon".into(),
                            "-RF".into(),
                            modpath.to_string_lossy().into_owned(),
                        ],
                        10,
                        &[],
                        false,
                    );
                }
                chmod(&bin_dst, 0o755);
                let (rc2, first2) = check_version(&inst);
                if !version_like(&first2) {
                    let why2 = if first2.is_empty() {
                        "无输出".to_string()
                    } else {
                        first2
                    };
                    inst.ui(&format!("! 安装器仍拒绝执行 --version（rc={rc2}；{why2}）"));
                    inst.ui(&format!(
                        "! 已确认是权限/挂载/SELinux 层；做静态校验：ELF64/aarch64 + parse-rules + 内嵌版本 {module_version}"
                    ));
                    if !bin_supports(&bin_dst, &module_version) {
                        inst.ui(&format!(
                            "! 提示：二进制内未找到 {module_version} 字样（版本号文本不同，继续安装）"
                        ));
                    }
                    inst.ui("! 静态校验通过；首次启动仍由版本门禁复核，若启动失败请修 SELinux/noexec 后重启");
                }
            } else {
                return abort(&format!(
                    "二进制无法执行 --version（rc={rc}；{why}）；不是权限问题，拒绝安装"
                ));
            }
        }
    }

    // ---- 迁移 + 旧缓存清理 ----
    inst.ilog("- 处理旧数据（只保留小配置，旧名单弃用）…");
    {
        let (d, o, l) = (data.clone(), opts.old_data.clone(), formal.clone());
        let rc = bounded_fork(20, move || migrate_data(&d, &o, &l));
        if rc != 0 {
            inst.ui("! 旧数据处理跳过/超时，用种子全新装（下次开机重试迁移）");
        }
    }
    // 抢救的 config/用户文件放回（config 原样胜过迁移带回的旧副本）
    if let Some(cfg) = &preserved_config {
        let _ = write_atomic(&data.join("config"), cfg);
    }
    for (name, body) in &preserved_user {
        let p = crate::paths::data_path(&data, name);
        // r183: IP 缓存抢救副本比现存大就覆盖 (迁移可能只
        // 带回种子级小文件, 缺失才放回救不了塌陷)。
        let cur = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if !p.is_file() || (matches!(name.as_str(), "ipcache.tsv" | "ipblock.list" | "ipblock.state" | "ipverdict_learn.tsv" | "learnai.tsv" | "captive_ips.txt" | "app_allow_domains.txt" | "app_allow_sync.tsv") && (body.len() as u64) > cur) {
            let _ = write_atomic(&p, body);
        }
    }
    inst.ilog("- 清理旧缓存（保留 config 与用户名单）…");
    let cloud_live = {
        let holder = data.join("run/.cloud_update.lock/holder");
        let mut live = false;
        if let Some(text) = read_lossy(&holder) {
            if let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() {
                live = pid_alive(pid);
            }
        }
        if !live {
            if let Ok(m) = std::fs::metadata(data.join("run/.cloud_update.lock")) {
                if let Ok(mt) = m.modified() {
                    if let Ok(age) = mt.elapsed() {
                        live = age.as_secs() < 180;
                    }
                }
            }
        }
        live
    };
    if cloud_live {
        inst.ilog("- 云端更新进行中，跳过云端锁与临时文件清理");
    }
    let mut clean_dirs = vec![data.clone()];
    if formal_data != data && formal_data.is_dir() {
        clean_dirs.push(formal_data.clone());
    }
    for dir in &clean_dirs {
        if !cloud_live {
            let _ = std::fs::remove_dir_all(dir.join("run/.cloud_update.lock"));
        }
        // r222: 清理扫顶层残留 + 三子目录
        for sub in ["", "run", "lists", "log"] {
            remove_glob(&dir.join(sub), &["*.bak", "*.guard.bak.[0-9]*"]);
        }
        for name in [
            ".status_slow.lock",
            "config.lock",
            ".panel_core.cache",
            ".panel_core.cache.ts",
            ".panel_tools.cache",
            ".panel_tools.cache.ts",
            ".panel_core.lock",
            ".panel_tools.lock",
            ".panel_core.last",
            ".panel_core.last.ts",
            ".panel_tools.last",
            ".panel_tools.last.ts",
            ".status_slow.env",
            ".ipblk_status.cache",
            ".ipblk_status.cache.ts",
            ".ipblk_status.lock",
        ] {
            for p in [crate::paths::data_path(dir, name), dir.join(name)] {
                if p.is_dir() && !p.is_symlink() {
                    let _ = std::fs::remove_dir_all(&p);
                } else {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        if !cloud_live {
          for sub in ["", "run", "lists", "log"] {
            remove_glob(
                &dir.join(sub),
                &[
                    "probe_*.txt",
                    "probe_r_*.txt",
                    "src_probe.*",
                    "cloud_progress.txt",
                    "cloud_progress.txt.tmp.*",
                    "*.tmp.*",
                    "dl_block_*",
                    "dl_allow_*",
                    "parsed_block*",
                    "parsed_allow*",
                    "ordered_*.txt",
                    "cands_*.txt",
                    "block_all.txt",
                    "allow_all.txt",
                    "block_merged.txt",
                    "allow_merged.txt",
                    "block_wild_merged.txt",
                    "allow_wild_merged.txt",
                    "src_status*.txt",
                ],
            );
          }
        }
        // .sources_view.*/.diag.* 只清 >10 分钟残留，活文件不碰
        for scan in [dir.clone(), dir.join("run")] {
        if let Ok(rd) = std::fs::read_dir(&scan) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with(".sources_view.") || name.starts_with(".diag.") {
                    let stale = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .map(|mt| mt.elapsed().map(|a| a.as_secs() > 600).unwrap_or(false))
                        .unwrap_or(false);
                    if stale {
                        let p = e.path();
                        if p.is_dir() && !p.is_symlink() {
                            let _ = std::fs::remove_dir_all(&p);
                        } else {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
            }
        }
        }
    }
    for name in [
        "ipblk.backend",
        ".ipblk.counts.4",
        ".ipblk.counts.6",
        ".ipblk.domain_base",
        "ebpf-experiment.log",
        "ipblk.ebpf.state",
    ] {
        let _ = std::fs::remove_file(crate::paths::data_path(&data, name));
        let _ = std::fs::remove_file(data.join(name));
    }
    // 废弃键剔除（EBPF_BOX_EXPERIMENT / r155 IPBLK_EBPF；其余 config 原样）
    if let Some(text) = read_lossy(&data.join("config")) {
        if text.lines().any(|l| {
            l.starts_with("EBPF_BOX_EXPERIMENT=") || l.starts_with("IPBLK_EBPF=")
        }) {
            let out: Vec<&str> = text
                .lines()
                .filter(|l| {
                    !l.starts_with("EBPF_BOX_EXPERIMENT=") && !l.starts_with("IPBLK_EBPF=")
                })
                .collect();
            let _ = write_atomic(&data.join("config"), (out.join("\n") + "\n").as_bytes());
        }
    }
    inst.ilog(
        "- 数据存模块目录 data/；黑白名单自动云端下载取新，失败保留旧名单（无旧名单才用种子）",
    );
    merge_log_gate(&data);

    // ---- r107 清旧配置换 Rust 配置（只清一次，标记缺失才走）----
    if !data.join("run/.rust_config_v1").is_file() {
        inst.ilog("- 清理旧配置，换 Rust 配置…");
        for name in [
            "config",
            "config.merge.log",
            "config.merge.log.1",
            ".panel_core.cache",
            ".panel_core.cache.ts",
            ".panel_tools.cache",
            ".panel_tools.cache.ts",
            ".status_slow.env",
            ".ipblk_status.cache",
            ".ipblk_status.cache.ts",
        ] {
            let _ = std::fs::remove_file(crate::paths::data_path(&data, name));
            let _ = std::fs::remove_file(data.join(name));
        }
        for sub in ["", "run", "lists", "log"] {
            remove_glob(&data.join(sub), &["*.bak"]);
        }
        let envs = vec![
            ("NORA_MODDIR".into(), modpath.to_string_lossy().into_owned()),
            ("NORA_DATA_DIR".into(), data.to_string_lossy().into_owned()),
            (
                "NORA_ADBLOCK_DIR".into(),
                data.to_string_lossy().into_owned(),
            ),
        ];
        let (rc, _) = if skip_exec {
            (1, String::new())
        } else {
            run_bounded(
                &[
                    bin_dst.to_string_lossy().into_owned(),
                    "config-init".into(),
                    "--force".into(),
                ],
                10,
                &envs,
                false,
            )
        };
        if rc == 0 && is_nonempty_file(&data.join("config")) {
            let _ = std::fs::write(
                data.join("run/.rust_config_v1"),
                format!("rust_config_v1 at={}\n", now_str()),
            );
            inst.ilog("- Rust 配置已写入（旧配置已清理）");
        } else {
            inst.ui("! Rust 配置写入失败，将用包内种子配置");
        }
    }

    // ---- config 播种/合并（已有值绝不重置）----
    let cfg_path = data.join("config");
    if !cfg_path.is_file() {
        let seed = seeds.get("config").cloned().unwrap_or_default();
        if write_atomic(&cfg_path, &seed) && is_nonempty_file(&cfg_path) {
            if is_upgrade {
                inst.ilog("- 配置种子已备（升级安装：旧配置与名单保留合并，不重置）");
            } else {
                inst.ilog(&format!("- 配置首次播种（{}）", cfg_path.display()));
            }
        } else {
            return abort(&format!("配置播种失败：无法写入 {}", cfg_path.display()));
        }
    } else {
        // 种子快照可能已被 customize 保留段的旧 config 覆盖，
        // 合并表并入 Rust 规范默认表，缺失键仍能补齐（已有值不动）。
        let mut seed = seeds.get("config").cloned().unwrap_or_default();
        seed.extend_from_slice(b"\n");
        seed.extend_from_slice(crate::panel::DEFAULT_CONFIG.as_bytes());
        match merge_config(&data, &seed) {
            Some(added) => {
                if added.is_empty() {
                    append_line(
                        &data.join("log/config.merge.log"),
                        &format!("{} merge: no new keys", now_str()),
                    );
                    inst.ilog("- 配置合并：无新增键");
                } else {
                    append_line(
                        &data.join("log/config.merge.log"),
                        &format!(
                            "{} merge: +{} keys: {}",
                            now_str(),
                            added.len(),
                            added.join(" ")
                        ),
                    );
                    inst.ilog(&format!(
                        "- 配置合并：新增 {} 个键（已有键原值不动）",
                        added.len()
                    ));
                    inst.ilog(&format!("  新增： {}", added.join(" ")));
                }
            }
            None => inst.ui(&format!(
                "! 配置合并落盘失败，保留原 {} 不动",
                cfg_path.display()
            )),
        }
        let mut off = String::new();
        if cfg_value(&cfg_path, "DOT_FILTER") != "1" {
            off.push_str(" DoT");
        }
        if cfg_value(&cfg_path, "DOH_FILTER") != "1" {
            off.push_str(" DoH");
        }
        if !off.is_empty() {
            append_line(
                &data.join("log/config.merge.log"),
                &format!(
                    "{} note: r27 DOT/DOH default-on for new installs; existing config keeps{} off, enable in panel",
                    now_str(),
                    off
                ),
            );
            inst.ilog(&format!(
                "- 提示：{off} 拦截未开（老配置保留原值）。新装默认开；想提高拦截率去面板开（DoT 开前会自动检查私人 DNS）"
            ));
        }
    }
    one_time_migrations(&inst);
    // 自愈残留清理（r58）
    let _ = std::fs::remove_dir_all("/data/adb/.nora_adblock_restore");
    let _ = std::fs::remove_file("/data/adb/post-fs-data.d/nora-adblock-restore.sh");
    let _ = std::fs::remove_file("/data/adb/service.d/nora-adblock-restore-service.sh");

    // ---- 种子播种 + 表合并 + 订阅源迁移 ----
    let seed_one = |inst: &Installer, name: &str| {
        let dst = crate::paths::data_path(&inst.data, name);
        if is_nonempty_file(&dst) {
            return;
        }
        match seeds.get(&crate::paths::rel(name)) {
            Some(body) => {
                if !write_atomic(&dst, body) || !is_nonempty_file(&dst) {
                    inst.ui(&format!(
                        "! 播种失败：无法写入 {}（空间/权限？）",
                        dst.display()
                    ));
                }
            }
            None => inst.ui(&format!(
                "! 播种失败：包内缺少 data/{name}（包损坏？），{} 未生成",
                dst.display()
            )),
        }
    };
    seed_one(&inst, "safety_whitelist.txt");
    if let Some(seed) = seeds.get("lists/safety_whitelist.txt") {
        match merge_missing_lines(
            seed,
            &data.join("lists/safety_whitelist.txt"),
            "# fix54r7: 升级合并补齐（包内新增、原文件缺失的行；用户行保留）",
        ) {
            Some(n) if n > 0 => {
                inst.ilog(&format!("- 安全白名单合并：补齐 {n} 行（已有行保留不动）"))
            }
            Some(_) => {}
            None => inst.ui("! 安全白名单合并落盘失败，保留原 safety_whitelist.txt 不动"),
        }
    }
    seed_one(&inst, "rule_sources.txt");
    migrate_rule_sources(&inst);
    seed_one(&inst, "doh_hosts.txt");
    if let Some(seed) = seeds.get("lists/doh_hosts.txt") {
        if let Some(n) = merge_missing_lines(
            seed,
            &data.join("lists/doh_hosts.txt"),
            "# fix54r40: 升级合并补齐端点（用户行保留）",
        ) {
            if n > 0 {
                inst.ilog(&format!("- DoH 端点表合并：补齐 {n} 行（已有行保留不动）"));
            }
        }
    }
    seed_one(&inst, "doh_nets.txt");
    if let Some(seed) = seeds.get("lists/doh_nets.txt") {
        if let Some(n) = merge_missing_lines(
            seed,
            &data.join("lists/doh_nets.txt"),
            "# r47: 升级合并补齐网段（用户行保留）",
        ) {
            if n > 0 {
                inst.ilog(&format!("- DoH 网段表合并：补齐 {n} 行（已有行保留不动）"));
            }
        }
    }
    seed_one(&inst, "user_blocklist.txt");
    seed_one(&inst, "user_whitelist.txt");
    seed_one(&inst, "blocklist.txt");
    seed_one(&inst, "whitelist.txt");
    seed_one(&inst, "block_wildcard.txt");
    seed_one(&inst, "allow_wildcard.txt");

    // dirty 标记：开机后重新同步云端规则
    for kv in [
        "RULE_DROP_GUARD=1",
        "RULE_DROP_GUARD_PCT=30",
        "RULE_DROP_GUARD_MIN=1000",
    ] {
        let k = kv.split('=').next().unwrap_or("");
        if cfg_value(&cfg_path, k).is_empty()
            && !read_lossy(&cfg_path)
                .map(|t| t.lines().any(|l| l.starts_with(&format!("{k}="))))
                .unwrap_or(false)
        {
            append_line(&cfg_path, kv);
        }
    }
    let sync_state = format!(
        "dirty=1\nreason=module_update\nmodule_version={module_version}\nmodule_versionCode={module_vc}\nat={}\n",
        now()
    );
    let _ = write_atomic(&data.join("run/rules_sync.state"), sync_state.as_bytes());
    inst.ilog("- 已标记：开机后重新同步云端规则（dirty=1）");
    if staging {
        inst.ilog("- staging 安装：名单重启后由 service 同步（dirty=1 已标记）");
    } else if data.join("run/.cloud_cleared").is_file() {
        inst.ilog("- 已清云端名单（.cloud_cleared）：不自动下载，手动更新恢复");
    }

    // ---- BoxProxy 检测（只认进程在跑，不认装着）----
    let bp_present = detect_boxproxy();
    let bp_state = if bp_present { "present" } else { "absent" };
    let bp_exempt = if bp_present { "on" } else { "off" };
    let _ = write_atomic(
        &data.join("run/boxproxy.state"),
        format!(
            "boxproxy={bp_state}\nexemptions={bp_exempt}\nchecked={}\n",
            now_str()
        )
        .as_bytes(),
    );
    chmod(&data.join("run/boxproxy.state"), 0o644);

    // ---- root 管理器 + 模式（官方信号）----
    let mgr = root_manager();
    let _ = std::fs::write(data.join("run/root_manager"), format!("manager={mgr}\n"));
    chmod(&data.join("run/root_manager"), 0o644);
    let _ = std::fs::remove_file(data.join("run/root_mode.state"));
    let rm = detect_root_mode(&data);
    inst.ilog(&format!("- root 模式自动识别: {}", rm.mode));
    if !rm.choice.is_empty() {
        inst.ilog(&format!(
            "- root 模式识别结果: {}（旧选择 {} 只兜底）",
            rm.mode, rm.choice
        ));
    } else {
        inst.ilog(&format!("- root 模式自动识别（无旧选择）: {}", rm.mode));
    }
    let jailbreak = rm.mode == "jailbreak";
    if jailbreak {
        inst.ui("- 越狱模式（临时 root）：装完选软重启生效，不要完整重启（临时 root 会失效）");
    }
    let restart_word = if jailbreak { "软重启" } else { "重启" };

    // ---- Magisk 面板入口（KSU WebUI）----
    if mgr == "magisk" {
        let (_, out) = run_bounded(
            &["pm".into(), "list".into(), "packages".into()],
            10,
            &[],
            true,
        );
        let mut webui_ok = out
            .lines()
            .any(|l| l.trim() == format!("package:{WEBUI_PKG}"));
        if !webui_ok && modpath.join("webui.apk").is_file() {
            inst.ilog("- Magisk 没有自带面板入口，正在安装随包附带的 KSU WebUI…");
            let apk_tmp = env_path("TMPDIR")
                .unwrap_or_else(|| PathBuf::from("/data/local/tmp"))
                .join(format!("webui.{}.apk", crate::sys::getpid_safe()));
            if copy_file(&modpath.join("webui.apk"), &apk_tmp) {
                let (rc, _) = run_bounded(
                    &[
                        "pm".into(),
                        "install".into(),
                        apk_tmp.to_string_lossy().into_owned(),
                    ],
                    90,
                    &[],
                    false,
                );
                if rc != 0 {
                    inst.ilog("- KSU WebUI 安装失败/超时，请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases");
                }
            }
            let _ = std::fs::remove_file(&apk_tmp);
            let (_, out) = run_bounded(
                &["pm".into(), "list".into(), "packages".into()],
                10,
                &[],
                true,
            );
            webui_ok = out
                .lines()
                .any(|l| l.trim() == format!("package:{WEBUI_PKG}"));
        }
        if webui_ok {
            inst.ilog("- 面板可用：打开 KSU WebUI，点本模块即可打开面板；或在 Magisk 里点模块的 Action 按钮");
        } else {
            inst.ilog("- 本包不含 KSU WebUI（webui.apk），Magisk 下没有面板入口；模块本身不受影响");
            inst.ilog("  请手动安装 KSU WebUI 再打开面板：https://github.com/5ec1cff/KsuWebUIStandalone/releases");
        }
    } else if mgr == "kernelsu" || mgr == "apatch" {
        inst.ilog(&format!("- 检测到 {mgr}：面板在管理器模块页直接打开"));
    } else {
        inst.ilog(
            "- 未识别 root 方案：面板请在 KernelSU / APatch 管理器里打开，Magisk 需另装 KSU WebUI",
        );
    }

    // ---- 双轨互斥：停 temproot 独立轨看护（数据保留）----
    let temproot = env_path("NORA_TEMPROOT_DEST").unwrap_or_else(|| PathBuf::from(TEMPROOT_DEST));
    if temproot.is_dir() && modpath != &temproot {
        inst.ilog("- 检测到 temproot 独立轨，停止其看护与守护（数据保留）");
        stop_watchdog_lock(
            &temproot.join("data/run/.service.lock/owner"),
            "nora_adblock_temproot/service.sh",
        );
        inst.ilog("- temproot 旧守护等软重启 service 互斥处理（安装期不 spawn）");
    }
    // ---- 旧守护判活（只确认，不 spawn）----
    let _ = std::fs::remove_file(data.join("run/.maintain-stop"));
    let _ = std::fs::remove_file(formal_data.join("run/.maintain-stop"));
    let mut started_ok = false;
    let mut old_pid = 0i32;
    if nora_enabled(&cfg_path) {
        for _ in 0..10 {
            if let Some(text) = read_lossy(&formal_data.join("run/daemon.pid")) {
                if let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() {
                    if pid_alive(pid) && cmdline_string(pid).contains("nora-adblockd") {
                        started_ok = true;
                        old_pid = pid;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if started_ok {
            inst.ilog(&format!(
                "- 旧守护保持拦截 (pid={old_pid})，{restart_word}时由 service 替换为新版"
            ));
        } else if staging {
            if jailbreak {
                inst.ui("! 旧版守护未确认运行：等软重启期间可能不拦截，请尽快软重启让新版生效");
            } else {
                inst.ui("! 旧版守护未确认运行：重启前可能不拦截，请尽快重启让新版生效");
            }
        } else {
            inst.ilog(&format!("- 守护未确认运行，{restart_word}后 service 拉起"));
        }
    } else {
        inst.ilog("- 总开关为关（ENABLED!=1）：不启动守护");
    }

    for name in [
        "config",
        "safety_whitelist.txt",
        "rule_sources.txt",
        "user_blocklist.txt",
        "user_whitelist.txt",
        "doh_hosts.txt",
        "doh_nets.txt",
    ] {
        chmod(&crate::paths::data_path(&data, name), 0o644);
    }
    for name in [
        "blocklist.txt",
        "whitelist.txt",
        "block_wildcard.txt",
        "allow_wildcard.txt",
    ] {
        chmod(&modpath.join("data").join(crate::paths::rel(name)), 0o644);
        chmod(&crate::paths::data_path(&data, name), 0o644);
    }
    for p in [
        modpath.join("remove"),
        modpath.join("disable"),
        formal.join("remove"),
        formal.join("disable"),
        PathBuf::from(UPDATE_MODDIR).join("remove"),
        PathBuf::from(UPDATE_MODDIR).join("disable"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_dir_all("/data/adb/.nora_adblock_restore");
    let _ = std::fs::remove_file("/data/adb/post-fs-data.d/nora-adblock-restore.sh");

    if jailbreak {
        if staging {
            inst.ui("- 安装完成：新版待软重启生效，请选软重启（不要完整重启，临时 root 会失效）");
        } else {
            inst.ui("- 安装完成：请选软重启生效（不要完整重启，临时 root 会失效）");
        }
    } else if staging || started_ok || nora_enabled(&cfg_path) {
        inst.ui("- 安装完成，重启后生效");
    } else {
        inst.ui("- 安装完成（总开关关着，守护未启动）");
    }
    if is_upgrade {
        inst.ilog("- 升级安装：已有规则保留，重启后继续拦截并自动检查云端更新");
    } else {
        inst.ilog("- 首次安装需联网拉一次规则：开机后自动更新，或进 WebUI「云端规则」点立即更新；拉取前不拦截");
    }
    // r154: 结尾复检再下结论——安装中途 Box 可能刚启动/重启，
    // 只用安装前段的快照写文案会与运行时不一致（diag 1948）。
    // 文案明确这是安装时刻快照，运行时守护持续跟随（三认）。
    let bp_final = detect_boxproxy();
    if bp_final != bp_present {
        let _ = write_atomic(
            &data.join("run/boxproxy.state"),
            format!(
                "boxproxy={}\nexemptions={}\nchecked={}\n",
                if bp_final { "present" } else { "absent" },
                if bp_final { "on" } else { "off" },
                now_str()
            )
            .as_bytes(),
        );
        chmod(&data.join("run/boxproxy.state"), 0o644);
    }
    if bp_final {
        inst.ilog("- BoxProxy 正在运行（安装时刻检测）：代理核心(uid 0)/应用 uid/代理 mark 豁免将启用，守护运行时持续跟随 uid/mark/模式变化");
    } else {
        inst.ilog("- BoxProxy 此刻未运行（安装时刻检测）：代理豁免暂未启用，开 Box 后守护自动检出并启用（无需重刷）");
    }
    0
}

/// 订阅源迁移：仓库改名、relayw 退役、主源 raw->jsDelivr、删 anti-AD。
fn migrate_rule_sources(inst: &Installer) {
    let path = inst.data.join("lists/rule_sources.txt");
    let Some(text) = read_lossy(&path) else {
        return;
    };
    let mut out = text.clone();
    if out.contains("ZhangAnAn0106/ad-dns-rules")
        || out.contains("nora-adblock-update.wazjy041006.workers.dev")
    {
        let has_relay = out.contains("rules.1006.ccwu.cc/rules/");
        let mut lines: Vec<String> = Vec::new();
        for line in out.lines() {
            let mut l = line.replace("ZhangAnAn0106/ad-dns-rules", "ZhangAnAn0106/ad-dns-AnAn");
            if l.contains("nora-adblock-update.wazjy041006.workers.dev/rules/") {
                if has_relay {
                    continue;
                }
                l = l.replace(
                    "https://nora-adblock-update.wazjy041006.workers.dev",
                    "https://rules.1006.ccwu.cc",
                );
                if let Some(stripped) = l.strip_suffix(" relayw") {
                    l = format!("{stripped} relay");
                }
            }
            lines.push(l);
        }
        out = lines.join("\n") + "\n";
        if write_atomic(&path, out.as_bytes()) {
            inst.ilog("- 已把订阅源旧仓库名迁移为 ad-dns-AnAn，relay 切 rules.1006.ccwu.cc");
        } else {
            inst.ui("! 订阅源改名迁移失败，保留原 rule_sources.txt");
            return;
        }
    }
    // 主源 raw -> jsDelivr（只改 block/allow 开头行，mirror 保留）
    let raw_prefix = "https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-rules/main/";
    let mut changed = false;
    let lines: Vec<String> = out
        .lines()
        .map(|l| {
            let mut parts = l.splitn(2, |c: char| c.is_whitespace());
            let head = parts.next().unwrap_or("");
            if (head == "block" || head == "allow") && l.contains(raw_prefix) {
                changed = true;
                l.replacen(
                    raw_prefix,
                    "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/",
                    1,
                )
            } else {
                l.to_string()
            }
        })
        .collect();
    if changed {
        out = lines.join("\n") + "\n";
        if write_atomic(&path, out.as_bytes()) {
            inst.ilog("- 已把订阅源主源 raw 地址迁移为 jsDelivr（mirror raw 兜底保留）");
        } else {
            inst.ui("! 订阅源迁移失败，保留原 rule_sources.txt");
            return;
        }
    }
    // 只留三条快稳线路：删已取消线路的 mirror 行（cloudflare/
    // fastly/gcore/api/raw），主源与 quantil/relay 保留。
    {
        let bad = [
            "https://0106.us.ci/",
            "https://fastly.jsdelivr.net/",
            "https://gcore.jsdelivr.net/",
            "https://api.github.com/",
            "https://raw.githubusercontent.com/",
        ];
        let lines: Vec<&str> = out
            .lines()
            .filter(|l| {
                !(l.starts_with("mirror ") && bad.iter().any(|h| l.contains(h)))
            })
            .collect();
        let body = lines.join("\n") + "\n";
        if body != out && !body.trim().is_empty() && write_atomic(&path, body.as_bytes()) {
            inst.ilog("- 订阅源只留三线路（primary/quantil/relay），已删取消线路");
            out = body;
        }
    }
    if out.contains("anti-ad.net") {
        let lines: Vec<&str> = out.lines().filter(|l| !l.contains("anti-ad.net")).collect();
        let body = lines.join("\n") + "\n";
        if !body.trim().is_empty() && write_atomic(&path, body.as_bytes()) {
            inst.ilog("- 已从订阅源移除 anti-AD（只留自建规则）");
        }
    }
}

/// BoxProxy 在跑判定：与 daemon/panel/ipblk 同一口径
/// （boxproxy::detect_box_proxy_detail：box.pid 验活+cmdline 前缀，
/// 或 app 核心 root+exe 非 shell+核心路径）。r154 前安装期自带
/// 一套宽松判定（空 cmdline 也算、任意进程含路径就算），与运行时
/// 结论能互相打架（diag 1948 install.log 写未运行、运行时
/// present），现统一。
fn detect_boxproxy() -> bool {
    crate::boxproxy::detect_box_proxy_detail().0
}

/// 停看护：锁 owner pid + cmdline 身份验证后 TERM，等退再 KILL。
fn stop_watchdog_lock(owner: &Path, needle: &str) {
    let Some(text) = read_lossy(owner) else {
        return;
    };
    let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() else {
        return;
    };
    if !cmdline_string(pid).contains(needle) {
        return;
    }
    kill_pid(pid, crate::sys::SIGTERM);
    for _ in 0..25 {
        if !pid_alive(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    if pid_alive(pid) && cmdline_string(pid).contains(needle) {
        kill_pid(pid, crate::sys::SIGKILL);
    }
}

/// install 入口。--keep-only = customize 保留段；缺省全量 impl。
pub fn install_cmd(args: &[String]) -> i32 {
    let mut keep_only = false;
    let mut modpath_arg: Option<PathBuf> = None;
    let mut data_arg: Option<PathBuf> = None;
    let mut arch = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keep-only" | "keep-only" => keep_only = true,
            "--modpath" if i + 1 < args.len() => {
                modpath_arg = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--data" if i + 1 < args.len() => {
                data_arg = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--arch" if i + 1 < args.len() => {
                arch = args[i + 1].clone();
                i += 1;
            }
            a if !a.starts_with('-') && modpath_arg.is_none() => {
                modpath_arg = Some(PathBuf::from(a));
            }
            _ => {}
        }
        i += 1;
    }
    let formal = env_path("NORA_LEGACY_MODULE_DIR").unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR));
    if keep_only {
        // customize 阶段 MODPATH 由安装器给；没给也只打提示不 abort
        // （与 shell 版一致，保留失败不挡安装）。
        let modpath = match modpath_arg
            .or_else(|| env_path("MODPATH"))
            .or_else(|| env_path("NORA_MODDIR"))
        {
            Some(p) => absolutize(p),
            None => {
                ui_print("- nora-adblockd 安装中…");
                ui_print("- 安装完成：临时 root 请选软重启、永久 root 请重启");
                return 0;
            }
        };
        return install_keep_only(&modpath, &formal);
    }
    let modpath = match modpath_arg
        .or_else(|| env_path("MODPATH"))
        .or_else(|| env_path("NORA_MODDIR"))
        .or_else(exe_moddir)
    {
        Some(p) => absolutize(p),
        None => {
            ui_print("MODPATH 为空（安装器未提供模块目录），无法安装");
            return 1;
        }
    };
    let opts = InstallOpts {
        modpath,
        data: data_arg,
        formal,
        old_data: env_path("NORA_OLD_DATA_DIR").unwrap_or_else(|| PathBuf::from(OLD_DATA_DIR)),
        arch,
        #[cfg(test)]
        skip_exec_check: false,
    };
    install_impl(&opts)
}

// ================= temproot（temproot.sh） =================

struct TempRoot {
    selfdir: PathBuf,
    dest: PathBuf,
    #[cfg(test)]
    uid_override: Option<u32>,
    #[cfg(test)]
    skip_start: bool,
}
impl TempRoot {
    fn data(&self) -> PathBuf {
        self.dest.join("data")
    }
    fn envs(&self) -> Vec<(String, String)> {
        let d = self.data().to_string_lossy().into_owned();
        vec![
            ("NORA_DATA_DIR".into(), d.clone()),
            ("NORA_ADBLOCK_DIR".into(), d.clone()),
            ("NORA_LIST_DIR".into(), format!("{d}/lists")),
            (
                "NORA_MODDIR".into(),
                self.dest.to_string_lossy().into_owned(),
            ),
        ]
    }
    fn need_root(&self) -> bool {
        #[cfg(test)]
        if let Some(u) = self.uid_override {
            if u != 0 {
                println!("需要 root: 先跑临时 root 再执行");
                return false;
            }
            return true;
        }
        if own_uid() != 0 {
            println!("需要 root: 先跑临时 root 再执行");
            return false;
        }
        true
    }
    fn root_mode(&self) -> String {
        let data = if self.data().is_dir() {
            self.data()
        } else {
            self.selfdir.join("data")
        };
        detect_root_mode(&data).mode
    }
    /// 有界停旧守护：优先本二进制子命令，缺失退 adblock.sh。
    fn bounded_adblock(&self, sub: &str, secs: u64) -> i32 {
        let bin = self.dest.join("nora-adblockd");
        if is_exec(&bin) && bin_supports(&bin, sub) {
            let (rc, _) = run_bounded(
                &[bin.to_string_lossy().into_owned(), sub.to_string()],
                secs,
                &self.envs(),
                false,
            );
            return rc;
        }
        let sh = self.dest.join("nora-adblockd");
        if sh.is_file() {
            let (rc, _) = run_bounded(
                &[
                    sh.to_string_lossy().into_owned(),
                    sub.to_string(),
                ],
                secs,
                &self.envs(),
                false,
            );
            return rc;
        }
        0
    }
    fn stop_watchdog(&self) {
        stop_watchdog_lock(
            &self.data().join("run/.service.lock/owner"),
            "nora_adblock_temproot/service.sh",
        );
    }
    fn write_maintain(&self) {
        let _ = ensure_data_dir(&self.data());
        let _ = std::fs::write(
            self.data().join("run/.maintain-stop"),
            format!("{} {}\n", now(), crate::sys::getpid_safe()),
        );
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> bool {
    if std::fs::create_dir_all(dst).is_err() {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(src) else {
        return false;
    };
    for e in rd.flatten() {
        let s = e.path();
        let d = dst.join(e.file_name());
        let ok = if s.is_dir() && !s.is_symlink() {
            copy_dir_recursive(&s, &d)
        } else {
            copy_file(&s, &d)
        };
        if !ok {
            return false;
        }
        if let Ok(m) = std::fs::metadata(&s) {
            chmod(&d, m.permissions().mode() & 0o777);
        }
    }
    true
}

impl TempRoot {
    fn do_install(&self) -> i32 {
        if !self.need_root() {
            return 1;
        }
        if !self.selfdir.join("module.prop").is_file() {
            println!("请在模块解压目录里运行 install");
            return 1;
        }
        if std::fs::create_dir_all(self.data()).is_err() {
            return 1;
        }
        // 覆盖前维护标志 + 停看护 + 有界停旧守护，防 cp 截断运行中文件
        self.write_maintain();
        self.stop_watchdog();
        if is_exec(&self.dest.join("nora-adblockd")) {
            let rc = self.bounded_adblock("force-stop", 25);
            if rc != 0 {
                println!(
                    "警告: 旧守护未能在 25 秒内停止 (rc={rc})，继续覆盖，启动后以新版为准；若拦截异常请重启后重跑 start"
                );
            }
        }
        // 代码覆盖更新，data/ 已有保留；文件 tmp+mv、目录整包换
        let mut fail = false;
        let pid = crate::sys::getpid_safe();
        if let Ok(rd) = std::fs::read_dir(&self.selfdir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "data" {
                    continue;
                }
                let src = e.path();
                if src.is_dir() && !src.is_symlink() {
                    let new_dir = self.dest.join(format!(".{name}.new.{pid}"));
                    let old_dir = self.dest.join(format!(".{name}.old.{pid}"));
                    let _ = std::fs::remove_dir_all(&new_dir);
                    if copy_dir_recursive(&src, &new_dir) {
                        let _ = std::fs::remove_dir_all(&old_dir);
                        let had_old = self.dest.join(&name).exists();
                        if had_old {
                            let _ = std::fs::rename(self.dest.join(&name), &old_dir);
                        }
                        if std::fs::rename(&new_dir, self.dest.join(&name)).is_ok() {
                            let _ = std::fs::remove_dir_all(&old_dir);
                        } else {
                            if old_dir.exists() {
                                let _ = std::fs::rename(&old_dir, self.dest.join(&name));
                            }
                            fail = true;
                            println!("警告: 目录 {name} 覆盖失败，保留旧版");
                        }
                    } else {
                        let _ = std::fs::remove_dir_all(&new_dir);
                        fail = true;
                        println!("警告: 目录 {name} 复制失败，保留旧版");
                    }
                } else if !copy_atomic(&src, &self.dest.join(&name)) {
                    fail = true;
                    println!("警告: 文件 {name} 覆盖失败，保留旧版");
                }
            }
        }
        // r222: 种子按新布局逐文件补缺 (lists/ 子目录内也要补)
        for sf in SEED_FILES {
            let src = self.selfdir.join("data").join(sf);
            let dst = self.data().join(sf);
            if src.is_file() && !dst.exists() {
                let _ = copy_file(&src, &dst);
            }
        }
        for (src_name, dst_name) in [
            ("nora-adblockd-arm64", "nora-adblockd"),
            ("nora-ipblock-arm64", "nora-ipblock"),
            ("ipset-arm64", "ipset"),
        ] {
            let src = self.dest.join("bin").join(src_name);
            if src.is_file() && !copy_atomic(&src, &self.dest.join(dst_name)) {
                fail = true;
                println!("警告: {dst_name} 覆盖失败，保留旧版");
            }
        }
        if let Ok(rd) = std::fs::read_dir(&self.dest) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().ends_with(".sh") {
                    chmod(&e.path(), 0o755);
                }
            }
        }
        for b in ["nora-adblockd", "nora-ipblock", "ipset"] {
            chmod(&self.dest.join(b), 0o755);
        }
        // r222: 先迁移旧顶层, 再清无用类 (临时 root 口径不变)
        let _ = crate::paths::migrate_layout(&self.data());
        let _ = crate::panel::sweep_useless(&self.data(), &self.dest);
        let bin = self.dest.join("nora-adblockd");
        if !is_exec(&bin) {
            println!("安装失败: 守护二进制不可执行");
            return 1;
        }
        // 二进制真能跑再启动（有界 --version）
        let (rc, out) = run_bounded(
            &[bin.to_string_lossy().into_owned(), "--version".into()],
            5,
            &[],
            true,
        );
        let first = out.lines().next().unwrap_or("").trim().to_string();
        if rc == 124 {
            println!("安装失败: 守护二进制 --version 5 秒无响应（包损坏/架构不符）");
            return 1;
        }
        if !version_like(&first) {
            println!(
                "安装失败: 守护二进制 --version 输出异常: {}（包损坏/架构不符）",
                if first.is_empty() {
                    "无输出"
                } else {
                    &first
                }
            );
            return 1;
        }
        if fail {
            println!("警告: 部分文件覆盖失败（见上），其余已更新");
        }
        println!(
            "已安装到 {} (root_mode={})",
            self.dest.display(),
            self.root_mode()
        );
        #[cfg(test)]
        if self.skip_start {
            return 0;
        }
        let start_rc = self.do_start();
        // 先启动再后台拉云规则，防 update-rules 的 restart 抢守护
        let bin_opt = module_bin(&self.dest);
        if let Some(b) = &bin_opt {
            if bin_supports(b, "update-rules") {
                spawn_detached(
                    Some(b),
                    &[b.to_string_lossy().into_owned(), "update-rules".into()],
                    &self.envs(),
                );
                return start_rc;
            }
        }
        spawn_detached(
            bin_opt.as_deref(),
            &[
                self.dest.join("nora-adblockd").to_string_lossy().into_owned(),
                "update-rules".into(),
            ],
            &self.envs(),
        );
        start_rc
    }

    fn do_start(&self) -> i32 {
        if !self.need_root() {
            return 1;
        }
        if !self.dest.join("service.sh").is_file() {
            println!("未安装, 先运行 install");
            return 1;
        }
        let _ = std::fs::remove_file(self.data().join("run/.maintain-stop"));
        let bin = module_bin(&self.dest);
        // adblock start（ENABLED=1 + ensure）与看护同时拉起
        match &bin {
            Some(b) if bin_supports(b, "watchdog") => {
                spawn_detached(
                    Some(b),
                    &[b.to_string_lossy().into_owned(), "start".into()],
                    &self.envs(),
                );
                spawn_detached(
                    Some(b),
                    &[b.to_string_lossy().into_owned(), "watchdog".into()],
                    &self.envs(),
                );
            }
            _ => {
                spawn_detached(
                    bin.as_deref(),
                    &[
                                                self.dest.join("nora-adblockd").to_string_lossy().into_owned(),
                        "start".into(),
                    ],
                    &self.envs(),
                );
                spawn_detached(
                    bin.as_deref(),
                    &[
                        "sh".into(),
                        self.dest.join("service.sh").to_string_lossy().into_owned(),
                    ],
                    &self.envs(),
                );
            }
        }
        for _ in 0..20 {
            std::thread::sleep(Duration::from_secs(1));
            if let Some(text) = read_lossy(&self.data().join("run/daemon.pid")) {
                if let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() {
                    if pid_alive(pid) && cmdline_string(pid).contains("nora-adblockd") {
                        println!(
                            "启动成功: 守护运行中 (pid={pid}), 拦截生效 (重启后需重跑临时 root 再 start)"
                        );
                        return 0;
                    }
                }
            }
        }
        println!(
            "启动未确认: 守护 20 秒内没起来，看 {}/data/log/daemon.log 末尾；看护仍在后台重试，稍后 {}/nora-adblockd temproot status 复查",
            self.dest.display(),
            self.dest.display()
        );
        1
    }

    fn do_stop(&self) -> i32 {
        if !self.need_root() {
            return 1;
        }
        self.write_maintain();
        self.stop_watchdog();
        let rc = self.bounded_adblock("stop", 25);
        if rc == 0 {
            println!("已停止（start 可恢复）");
            0
        } else {
            println!(
                "停止未确认 (rc={rc})：看 {}/data/log/daemon.log；维护标志 180 秒内看护不会拉回",
                self.dest.display()
            );
            1
        }
    }

    fn do_uninstall(&self) -> i32 {
        if !self.need_root() {
            return 1;
        }
        self.write_maintain();
        self.stop_watchdog();
        if is_exec(&self.dest.join("nora-adblockd")) {
            let rc = self.bounded_adblock("force-stop", 25);
            if rc != 0 {
                println!("警告: 守护未能在 25 秒内停止 (rc={rc})，继续删目录；链残留重启后消失");
            }
        }
        let _ = std::fs::remove_dir_all(&self.dest);
        if self.dest.exists() {
            println!(
                "卸载未完成: {} 仍存在（有进程占着？重启后手动删）",
                self.dest.display()
            );
            return 1;
        }
        println!("已卸载 temproot 独立轨");
        0
    }

    fn do_soft_reboot(&self) -> i32 {
        if !self.need_root() {
            return 1;
        }
        use std::os::unix::process::CommandExt;
        for k in ["/data/adb/ksud", "/data/adb/ksu/bin/ksud"] {
            if is_exec(Path::new(k)) {
                let _ = std::process::Command::new(k).arg("soft-reboot").exec();
            }
        }
        if let Some(ksud) = crate::util::look_path("ksud") {
            let _ = std::process::Command::new(ksud).arg("soft-reboot").exec();
        }
        println!("找不到 ksud: 在 KernelSU 管理器里选软重启");
        1
    }
}

/// temproot 入口：install|start|stop|status|mode|soft-reboot|
/// uninstall|diag（缺省 status）。
pub fn temproot_cmd(args: &[String]) -> i32 {
    let mut selfdir_arg: Option<PathBuf> = None;
    let mut dest_arg: Option<PathBuf> = None;
    let mut sub = "status".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--selfdir" if i + 1 < args.len() => {
                selfdir_arg = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--dest" if i + 1 < args.len() => {
                dest_arg = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            a if !a.starts_with('-') => sub = a.to_string(),
            _ => {}
        }
        i += 1;
    }
    let tr = TempRoot {
        selfdir: absolutize(
            selfdir_arg
                .or_else(|| env_path("NORA_TEMPROOT_SELFDIR"))
                .or_else(exe_moddir)
                .unwrap_or_else(|| PathBuf::from(".")),
        ),
        dest: dest_arg
            .or_else(|| env_path("NORA_TEMPROOT_DEST"))
            .unwrap_or_else(|| PathBuf::from(TEMPROOT_DEST)),
        #[cfg(test)]
        uid_override: None,
        #[cfg(test)]
        skip_start: false,
    };
    match sub.as_str() {
        "install" => tr.do_install(),
        "start" => tr.do_start(),
        "stop" => tr.do_stop(),
        "uninstall" => tr.do_uninstall(),
        "diag" => {
            let bin = tr.dest.join("nora-adblockd");
            if is_exec(&bin) && bin_supports(&bin, "diag-export") {
                let (rc, out) = run_bounded(
                    &[bin.to_string_lossy().into_owned(), "diag-export".into()],
                    300,
                    &tr.envs(),
                    true,
                );
                print!("{out}");
                rc
            } else {
                let (rc, out) = run_bounded(
                    &[
                                                tr.dest.join("nora-adblockd").to_string_lossy().into_owned(),
                        "diag-export".into(),
                    ],
                    300,
                    &tr.envs(),
                    true,
                );
                print!("{out}");
                rc
            }
        }
        "mode" => {
            println!("{}", tr.root_mode());
            0
        }
        "soft-reboot" => tr.do_soft_reboot(),
        "status" => {
            println!("root_mode={}", tr.root_mode());
            if is_exec(&tr.dest.join("nora-adblockd")) {
                let (_, out) = run_bounded(
                    &[
                                                tr.dest.join("nora-adblockd").to_string_lossy().into_owned(),
                        "status".into(),
                    ],
                    30,
                    &tr.envs(),
                    true,
                );
                for line in out.lines() {
                    if line.starts_with("running=") || line.starts_with("state_class=") {
                        println!("{line}");
                    }
                }
            }
            0
        }
        _ => {
            println!("用法: nora-adblockd temproot install|start|stop|status|mode|soft-reboot|uninstall");
            2
        }
    }
}

// ================= post-fs-data（post-fs-data.sh） =================

struct PostFsOpts {
    moddir: PathBuf,
    data: PathBuf,
    old_data: PathBuf,
    formal: PathBuf,
    #[cfg(test)]
    skip_spawn: bool,
}

/// 看护 cmdline 判定（空格拼串口径）：旧 shell 看护 service.sh
/// 与 Rust 看护 `<moddir>/nora-adblockd[-arm64] watchdog` 都认。
/// Rust 形态要求带本模块路径标记，防误判同名进程；守护本体
/// （--start）与其它子命令不匹配。
fn is_watchdog_cmd(cmd: &str, moddir: &Path) -> bool {
    let m = moddir.display().to_string();
    if cmd.contains(&format!("{m}/service.sh"))
        || cmd.contains("/nora_adblock/service.sh")
        || cmd.contains("/nora_adblock_temproot/service.sh")
    {
        return true;
    }
    let ours_path = cmd.contains(&format!("{m}/nora-adblockd"))
        || cmd.contains(&format!("{m}/bin/nora-adblockd"))
        || cmd.contains("/nora_adblock/nora-adblockd")
        || cmd.contains("/nora_adblock/bin/nora-adblockd")
        || cmd.contains("/nora_adblock_temproot/nora-adblockd")
        || cmd.contains("/nora_adblock_temproot/bin/nora-adblockd");
    ours_path
        && (cmd.contains("nora-adblockd watchdog")
            || cmd.contains("nora-adblockd-arm64 watchdog"))
}
/// daemon-run wrapper cmdline 判定：旧 daemon-run.sh 与 Rust
/// `nora-adblockd daemon-run …` 都认（带本模块路径标记）。
fn is_daemon_run_cmd(cmd: &str, moddir: &Path) -> bool {
    let m = moddir.display().to_string();
    if cmd.contains(&format!("{m}/daemon-run.sh"))
        || cmd.contains("/nora_adblock/daemon-run.sh")
        || cmd.contains("/nora_adblock_temproot/daemon-run.sh")
    {
        return true;
    }
    let ours_path = cmd.contains(&format!("{m}/nora-adblockd"))
        || cmd.contains(&format!("{m}/bin/nora-adblockd"))
        || cmd.contains("/nora_adblock/nora-adblockd")
        || cmd.contains("/nora_adblock/bin/nora-adblockd")
        || cmd.contains("/nora_adblock_temproot/nora-adblockd")
        || cmd.contains("/nora_adblock_temproot/bin/nora-adblockd");
    ours_path
        && (cmd.contains("nora-adblockd daemon-run")
            || cmd.contains("nora-adblockd-arm64 daemon-run"))
}

/// service 看护是否在跑（锁 owner pid 存活 + cmdline 精确含路径）。
fn service_running(data: &Path, moddir: &Path) -> bool {
    let Some(text) = read_lossy(&data.join("run/.service.lock/owner")) else {
        return false;
    };
    let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() else {
        return false;
    };
    if !pid_alive(pid) {
        return false;
    }
    is_watchdog_cmd(&cmdline_string(pid), moddir)
}

fn post_fs_data_impl(opts: &PostFsOpts) -> i32 {
    let moddir = &opts.moddir;
    let data = &opts.data;
    let staging = is_staging(moddir);
    // 关继承的 pipe/socket fd（管理器管道 fd>=10），与 trampoline 同口径
    crate::detach::close_inherited_fds();
    // 捕获官方 runtime mode 落盘（面板无 env 上下文靠它）
    let official = official_mode(&env_str("KSU_RUNTIME_MODE"), &env_str("KSU_LATE_LOAD"));
    if !official.is_empty() {
        let boot = boot_id();
        if !boot.is_empty() && ensure_data_dir(data) {
            let _ = write_atomic(
                &data.join("run/.ksu_runtime"),
                format!("boot_id={boot}\nmode={official}\n").as_bytes(),
            );
        }
    }
    // remove 标记在只退出不拉守护（卸载走 KSU 正常流程）
    if !staging && (moddir.join("remove").is_file() || opts.formal.join("remove").is_file()) {
        return 0;
    }
    // 清上一轮安装残留维护标志（只删文件，绝不在 modules_update 建目录）
    for p in [
        data.join("run/.maintain-stop"),
        opts.formal.join("data/run/.maintain-stop"),
        PathBuf::from(UPDATE_MODDIR).join("data/run/.maintain-stop"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    let _ = ensure_data_dir(data);
    // r222: 首启迁移旧顶层进 lists/run/log (幂等)
    let _ = crate::paths::migrate_layout(data);
    // 开机阶段标记（root 模式启发用，只正式目录写）
    if !staging {
        let boot = boot_id();
        if !boot.is_empty() {
            let _ = write_atomic(
                &data.join("run/.boot_stage"),
                format!("boot_id={boot}\nuptime={}\n", uptime_secs()).as_bytes(),
            );
        }
    }
    // 清 modules_update 毒目录（无 module.prop 残留）
    let moddir_s = moddir.to_string_lossy().into_owned();
    if moddir_s.contains("/modules/") && !staging {
        let upd = PathBuf::from(moddir_s.replacen("/modules/", "/modules_update/", 1));
        // r129: 同 watchdog 年龄门，防安装窗口误删 staging。
        let upd_mt = std::fs::metadata(&upd)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if upd.is_dir()
            && !upd.join("module.prop").is_file()
            && upd_mt > 0
            && now() - upd_mt > 600
            && upd
                .to_string_lossy()
                .ends_with("/modules_update/nora_adblock")
        {
            let _ = std::fs::remove_dir_all(&upd);
        }
    }
    // 迁移有界 20 秒，失败记日志照常开机（幂等下次重试）
    {
        let (d, o, l) = (data.clone(), opts.old_data.clone(), opts.formal.clone());
        let rc = bounded_fork(20, move || migrate_data(&d, &o, &l));
        if rc != 0 {
            append_line(
                &data.join("log/migrate.log"),
                &format!(
                    "{} post-fs-data: migrate rc={} (continuing boot, will retry next boot)",
                    now_str(),
                    rc
                ),
            );
        }
    }
    // 开机清上次开机面板/status 缓存与死锁（只正式目录）
    if !staging {
        for name in [
            ".panel_core.cache",
            ".panel_core.cache.ts",
            ".panel_tools.cache",
            ".panel_tools.cache.ts",
            ".panel_core.last",
            ".panel_core.last.ts",
            ".panel_tools.last",
            ".panel_tools.last.ts",
            ".status_slow.env",
            ".ipblk_status.cache",
            ".ipblk_status.cache.ts",
        ] {
            let _ = std::fs::remove_file(crate::paths::data_path(data, name));
            let _ = std::fs::remove_file(data.join(name));
        }
        for name in [
            ".panel_core.lock",
            ".panel_tools.lock",
            ".status_slow.lock",
            ".ipblk_status.lock",
        ] {
            let _ = std::fs::remove_dir_all(crate::paths::data_path(data, name));
            let _ = std::fs::remove_dir_all(data.join(name));
        }
        for (lock, file) in [
            (".restart.lock", "pid"),
            ("config.lock", "holder"),
            (".cloud_update.lock", "holder"),
        ] {
            let dir = crate::paths::data_path(data, lock);
            if !dir.is_dir() {
                continue;
            }
            let pid = read_lossy(&dir.join(file)).and_then(|t| {
                t.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<i32>().ok())
            });
            match pid {
                Some(p) if pid_alive(p) => {}
                _ => {
                    let _ = std::fs::remove_dir_all(&dir);
                }
            }
        }
    }
    #[cfg(test)]
    if opts.skip_spawn {
        return 0;
    }
    let envs = vec![
        ("NORA_MODDIR".into(), moddir.to_string_lossy().into_owned()),
        ("NORA_DATA_DIR".into(), data.to_string_lossy().into_owned()),
        (
            "NORA_ADBLOCK_DIR".into(),
            data.to_string_lossy().into_owned(),
        ),
        ("NORA_LIST_DIR".into(), data.join("lists").to_string_lossy().into_owned()),
        ("NORA_DETACHED".into(), "1".into()),
    ];
    let bin = module_bin(moddir);
    // 拉看护（优先本二进制 watchdog，旧二进制退 service.sh）
    if moddir.join("service.sh").is_file() && !service_running(data, moddir) {
        match &bin {
            Some(b) if bin_supports(b, "watchdog") => spawn_detached(
                Some(b),
                &[b.to_string_lossy().into_owned(), "watchdog".into()],
                &envs,
            ),
            _ => spawn_detached(
                bin.as_deref(),
                &[
                    "sh".into(),
                    moddir.join("service.sh").to_string_lossy().into_owned(),
                ],
                &envs,
            ),
        }
    }
    if !nora_enabled(&data.join("config")) {
        return 0;
    }
    // service 缺失（包损坏）才在这里兜底 ensure，防双路竞态
    if !moddir.join("service.sh").is_file() {
        match &bin {
            Some(b) if bin_supports(b, "ensure") => spawn_detached(
                Some(b),
                &[b.to_string_lossy().into_owned(), "ensure".into()],
                &envs,
            ),
            _ => spawn_detached(
                bin.as_deref(),
                &[
                    moddir.join("nora-adblockd").to_string_lossy().into_owned(),
                    "ensure".into(),
                ],
                &envs,
            ),
        }
    }
    // 延时 12 秒补 IP 层/853 链（fork detached，不占开机管道）
    let (d2, m2, e2, b2) = (data.clone(), moddir.clone(), envs.clone(), bin.clone());
    let pid = unsafe { crate::sys::fork() };
    if pid == 0 {
        unsafe { crate::sys::setsid() };
        for fd in crate::sys::list_fds() {
            if fd > 2 {
                unsafe { crate::sys::close(fd) };
            }
        }
        std::thread::sleep(Duration::from_secs(12));
        let cfg = d2.join("config");
        if nora_enabled(&cfg) {
            let mut mode = cfg_value(&cfg, "IPBLK_MODE");
            if !matches!(mode.as_str(), "0" | "1" | "2") {
                mode = cfg_value(&cfg, "QUIC_MODE");
            }
            if mode == "2" {
                // IP 层本体在二进制内（ipblk.rs）；旧二进制无该子命令
                // 时才退 adblock.sh iprev-ensure。
                match &b2 {
                    Some(b) if bin_supports(b, "iprev-ensure") => {
                        run_bounded(
                            &[b.to_string_lossy().into_owned(), "iprev-ensure".into()],
                            180,
                            &e2,
                            false,
                        );
                    }
                    _ => {
                        run_bounded(
                            &[
                                m2.join("nora-adblockd").to_string_lossy().into_owned(),
                                "iprev-ensure".into(),
                            ],
                            180,
                            &e2,
                            false,
                        );
                    }
                }
            }
            if cfg_value(&cfg, "DOT_FILTER") == "1" {
                let (_, out) = run_bounded(
                    &[
                        "iptables".into(),
                        "-w".into(),
                        "5".into(),
                        "-t".into(),
                        "mangle".into(),
                        "-S".into(),
                        "NORA_ADBLOCK".into(),
                    ],
                    10,
                    &e2,
                    true,
                );
                if !crate::rules::chain_has_dot_rule(&out) {
                    match &b2 {
                        Some(b) if bin_supports(b, "ensure") => {
                            run_bounded(
                                &[b.to_string_lossy().into_owned(), "ensure".into()],
                                180,
                                &e2,
                                false,
                            );
                        }
                        _ => {
                            run_bounded(
                                &[
                                                                        m2.join("nora-adblockd").to_string_lossy().into_owned(),
                                    "ensure".into(),
                                ],
                                180,
                                &e2,
                                false,
                            );
                        }
                    }
                }
            }
        }
        unsafe { crate::sys::_exit(0) };
    }
    0
}

/// post-fs-data 入口：开机早期捕获官方信号、迁移、清缓存、拉看护，
/// 失败不阻塞开机。薄壳须先 --detach trampoline 再 exec 本子命令。
pub fn post_fs_data_cmd() -> i32 {
    let moddir = resolve_moddir(None);
    let data = env_path("NORA_DATA_DIR")
        .or_else(|| env_path("NORA_ADBLOCK_DIR"))
        .unwrap_or_else(|| moddir.join("data"));
    let opts = PostFsOpts {
        moddir,
        data,
        old_data: env_path("NORA_OLD_DATA_DIR").unwrap_or_else(|| PathBuf::from(OLD_DATA_DIR)),
        formal: env_path("NORA_LEGACY_MODULE_DIR").unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR)),
        #[cfg(test)]
        skip_spawn: false,
    };
    post_fs_data_impl(&opts)
}

// ================= uninstall（uninstall.sh） =================

struct UninstallOpts {
    moddir: PathBuf,
    data: PathBuf,
    old_data: PathBuf,
    legacy: PathBuf,
    temproot: PathBuf,
    #[cfg(test)]
    skip_system: bool,
}

/// staging 误跑判定（r61，零副作用）：modules_update staging 且已装
/// 模块存在且无 remove 标记 -> 真卸载不成立，直接退出什么都不动。
fn uninstall_staging_guard(moddir: &Path) -> bool {
    let s = moddir.to_string_lossy().into_owned();
    if !s.ends_with("/modules_update/nora_adblock") {
        return false;
    }
    let installed = PathBuf::from(format!(
        "{}/modules/nora_adblock",
        s.trim_end_matches("/modules_update/nora_adblock")
    ));
    installed.join("module.prop").is_file()
        && !moddir.join("remove").is_file()
        && !installed.join("remove").is_file()
}
fn safe_chain_name(s: &str, dflt: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        s.to_string()
    } else {
        dflt.to_string()
    }
}
fn safe_upstream(s: &str, dflt: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
    {
        s.to_string()
    } else {
        dflt.to_string()
    }
}
/// -S OUTPUT 行里以「-j 链名」结尾的跳转行解析（token 白名单校验，
/// 含引号/分号等怪字符的行不拼命令）。返回 -D 参数（不含 -A）。
fn parse_jump_delete(line: &str, chain: &str) -> Option<Vec<String>> {
    let suffix = format!("-j {chain}");
    if !line.ends_with(&suffix) {
        return None;
    }
    let rest = line.strip_prefix("-A ")?;
    if !rest
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "_./:+@ -".contains(c))
    {
        return None;
    }
    Some(rest.split_whitespace().map(|s| s.to_string()).collect())
}
/// -S 全表声明里枚举 NORA_* 链名。
fn parse_nora_chains(s_output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in s_output.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("-N") {
            if let Some(name) = it.next() {
                if name.starts_with("NORA_")
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}
/// 分桶子链名判定：<base 截 20>_<a|t><hex>。
fn is_bucket_chain(name: &str, base: &str) -> bool {
    let prefix: String = base.chars().take(20).collect();
    for tag in ["_a", "_t"] {
        if let Some(rest) = name.strip_prefix(&format!("{prefix}{tag}")) {
            return !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        }
    }
    false
}

fn ipt_run(bin: &str, args: &[String]) -> (i32, String) {
    let mut argv = vec![bin.to_string(), "-w".into(), "5".into()];
    argv.extend(args.iter().cloned());
    run_bounded(&argv, 15, &[], true)
}
/// 删一条链：先解析 -S OUTPUT/INPUT 跳转逐条 -D（循环到删不动），
/// 裸跳转兜底，再 -F/-X 链本身。
fn del_chain(bin: &str, table: &str, chain: &str) {
    for hook in ["OUTPUT", "INPUT"] {
        for _ in 0..16 {
            let (_, out) = ipt_run(bin, &["-t".into(), table.into(), "-S".into(), hook.into()]);
            let Some(args) = out.lines().find_map(|l| parse_jump_delete(l, chain)) else {
                break;
            };
            let mut del = vec!["-t".to_string(), table.to_string(), "-D".to_string()];
            del.extend(args);
            let (rc, _) = ipt_run(bin, &del);
            if rc != 0 {
                break;
            }
        }
        for _ in 0..4 {
            let (rc, _) = ipt_run(
                bin,
                &[
                    "-t".into(),
                    table.into(),
                    "-D".into(),
                    hook.into(),
                    "-j".into(),
                    chain.into(),
                ],
            );
            if rc != 0 {
                break;
            }
        }
    }
    ipt_run(bin, &["-t".into(), table.into(), "-F".into(), chain.into()]);
    ipt_run(bin, &["-t".into(), table.into(), "-X".into(), chain.into()]);
}

/// 按 cmdline 精确匹配本模块进程并停掉（看护/worker/云更新/wrapper），
/// 只认带本模块路径的 cmdline，先 TERM 等 3 秒再 KILL。
fn kill_ours(moddir: &Path) {
    let self_pid = crate::sys::getpid_safe();
    let moddir_s = moddir.to_string_lossy().into_owned();
    let mut pids: Vec<i32> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<i32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let cmd = cmdline_string(pid);
            if cmd.is_empty() {
                continue;
            }
            let ours = is_watchdog_cmd(&cmd, moddir)
                || is_daemon_run_cmd(&cmd, moddir)
                || cmd.contains("/nora_adblock_temproot/adblock.sh")
                || cmd.contains("/nora_adblock_temproot/nora-ipblock")
                || (cmd.contains("/nora_adblock/adblock.sh")
                    && (cmd.contains("iprev-worker")
                        || cmd.contains("iprev-refresh")
                        || cmd.contains("iprev-tick")
                        || cmd.contains("update-rules")
                        || cmd.contains("probe-sources")))
                || cmd.contains(&format!("{moddir_s}/nora-ipblock"))
                || cmd.contains("/nora_adblock/nora-ipblock");
            if ours {
                pids.push(pid);
            }
        }
    }
    if pids.is_empty() {
        return;
    }
    for pid in &pids {
        kill_pid(*pid, crate::sys::SIGTERM);
    }
    for _ in 0..3 {
        if pids.iter().all(|p| !pid_alive(*p)) {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    for pid in &pids {
        if pid_alive(*pid) {
            kill_pid(*pid, crate::sys::SIGKILL);
        }
    }
}

fn uninstall_impl(opts: &UninstallOpts) -> i32 {
    let moddir = &opts.moddir;
    let data = &opts.data;
    // staging 误跑保护前置、零副作用（r61）
    if uninstall_staging_guard(moddir) {
        return 0;
    }
    #[cfg(not(test))]
    let skip_system = false;
    #[cfg(test)]
    let skip_system = opts.skip_system;
    // WiFi 探测地址恢复系统默认（只删本模块写过的值）
    if !skip_system && crate::util::look_path("settings").is_some() {
        for (key, val) in [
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
        ] {
            let (_, out) = run_bounded(
                &["settings".into(), "get".into(), "global".into(), key.into()],
                10,
                &[],
                true,
            );
            if out.trim_end_matches(['\r', '\n']) == val {
                run_bounded(
                    &["settings".into(), "delete".into(), "global".into(), key.into()],
                    10,
                    &[],
                    false,
                );
            }
        }
    }
    // 删目录前读自定义链名/上游/旁路表号，读不到用写死默认值
    let cfg = data.join("config");
    let chain4 = safe_chain_name(&cfg_value(&cfg, "IPBLK_CHAIN4"), "NORA_AD_IP");
    let chain6 = safe_chain_name(&cfg_value(&cfg, "IPBLK_CHAIN6"), "NORA_AD_IP6");
    let up1 = safe_upstream(&cfg_value(&cfg, "IPBLOCK_UPSTREAM"), "223.5.5.5");
    let up2 = safe_upstream(&cfg_value(&cfg, "IPBLOCK_UPSTREAM2"), "119.29.29.29");
    let qnum = {
        let v = cfg_value(&cfg, "QUICD_QUEUE");
        if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) {
            v
        } else {
            "47".to_string()
        }
    };
    let net_table = {
        let text = read_lossy(&data.join("run/ipblk.net")).unwrap_or_default();
        let mut v = String::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("net_table=") {
                v = trim_cfg(rest).to_string();
            }
        }
        v
    };
    // 先维护标志 + 杀看护，再停守护（顺序不能乱）
    let _ = ensure_data_dir(data);
    let _ = std::fs::write(
        data.join("run/.maintain-stop"),
        format!("{} {}\n", now(), crate::sys::getpid_safe()),
    );
    kill_ours(moddir);
    let bin = moddir.join("nora-adblockd");
    if bin.is_file() && !is_exec(&bin) {
        chmod(&bin, 0o755);
    }
    if !skip_system && is_exec(&bin) {
        run_bounded(
            &[bin.to_string_lossy().into_owned(), "--stop".into()],
            30,
            &[],
            false,
        );
    }
    if let Some(text) = read_lossy(&data.join("run/daemon.pid")) {
        if let Ok(pid) = text.split_whitespace().next().unwrap_or("").parse::<i32>() {
            if pid_alive(pid) && cmdline_string(pid).contains("nora-adblockd") {
                kill_pid(pid, crate::sys::SIGTERM);
                std::thread::sleep(Duration::from_secs(2));
                if pid_alive(pid) {
                    kill_pid(pid, crate::sys::SIGKILL);
                }
            }
        }
    }
    kill_ours(moddir);

    if !skip_system {
        // 清全部自家链（v4/v6 × filter/mangle/nat，链名枚举写死）
        let mut chains: Vec<String> = [
            "NORA_ADBLOCK",
            "NORA_ADBLOCK_IN",
            "NORA_ADBLOCK_REJ",
            "NORA_AD_IP",
            "NORA_AD_IP_t",
            "NORA_AD_IP_n",
            "NORA_AD_IP6",
            "NORA_AD_IP6_t",
            "NORA_AD_IP6_n",
            "NORA_AD_443",
            "NORA_AD_443_6",
            "NORA_AD_DOQ",
            "NORA_AD_DOQ6",
            "NORA_QUIC_IP4",
            "NORA_QUIC_IP6",
            "NORA_APP_UID",
            "NORA_APP_UID6",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for c in [&chain4, &chain6] {
            chains.push(c.clone());
            chains.push(format!("{c}_t"));
            chains.push(format!("{c}_n"));
        }
        for bin_name in ["iptables", "ip6tables"] {
            if crate::util::look_path(bin_name).is_none() {
                continue;
            }
            for table in ["filter", "mangle", "nat"] {
                for ch in &chains {
                    del_chain(bin_name, table, ch);
                }
            }
            // OUTPUT 直挂旧规则（443 NFQUEUE / mark RETURN）
            for bypass in [true, false] {
                for _ in 0..8 {
                    let mut args: Vec<String> = [
                        "-t",
                        "filter",
                        "-D",
                        "OUTPUT",
                        "-p",
                        "udp",
                        "--dport",
                        "443",
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &qnum,
                    ]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                    if bypass {
                        args.push("--queue-bypass".into());
                    }
                    let (rc, _) = ipt_run(bin_name, &args);
                    if rc != 0 {
                        break;
                    }
                }
            }
            for mark in ["16777216", "33554432", "50331648"] {
                for _ in 0..4 {
                    let (rc, _) = ipt_run(
                        bin_name,
                        &[
                            "-t".into(),
                            "filter".into(),
                            "-D".into(),
                            "OUTPUT".into(),
                            "-p".into(),
                            "udp".into(),
                            "--dport".into(),
                            "443".into(),
                            "-m".into(),
                            "mark".into(),
                            "--mark".into(),
                            mark.into(),
                            "-j".into(),
                            "RETURN".into(),
                        ],
                    );
                    if rc != 0 {
                        break;
                    }
                }
            }
            // 分桶子链 + 内核实况动态枚举全部 NORA_* 链
            for base in ["NORA_AD_IP", "NORA_AD_IP6", &chain4, &chain6] {
                let (_, out) = ipt_run(bin_name, &["-t".into(), "filter".into(), "-S".into()]);
                for ch in parse_nora_chains(&out) {
                    if is_bucket_chain(&ch, base) {
                        del_chain(bin_name, "filter", &ch);
                    }
                }
            }
            for table in ["filter", "mangle", "nat"] {
                let (_, out) = ipt_run(bin_name, &["-t".into(), table.into(), "-S".into()]);
                for ch in parse_nora_chains(&out) {
                    del_chain(bin_name, table, &ch);
                }
            }
        }
        // 旧 eBPF 程序残留（只摘自家 nora_ebpf）/ ipset 集合 / nft 表
        if is_exec(&bin) {
            run_bounded(
                &[bin.to_string_lossy().into_owned(), "--ebpf-detach".into()],
                30,
                &[],
                false,
            );
        }
        let ipset_bin = if is_exec(&moddir.join("ipset")) {
            Some(moddir.join("ipset").to_string_lossy().into_owned())
        } else {
            crate::util::look_path("ipset").map(|p| p.to_string_lossy().into_owned())
        };
        if let Some(ib) = ipset_bin {
            for sn in [
                "NORA_AD_IP",
                "NORA_AD_IP6",
                "NORA_AD_IP_t",
                "NORA_AD_IP6_t",
                "NORA_QP_SET",
            ] {
                run_bounded(&[ib.clone(), "destroy".into(), sn.into()], 15, &[], false);
            }
        }
        if crate::util::look_path("nft").is_some() {
            for t in ["nora_quic_ip", "nora_qp_probe"] {
                run_bounded(
                    &[
                        "nft".into(),
                        "delete".into(),
                        "table".into(),
                        "inet".into(),
                        t.into(),
                    ],
                    15,
                    &[],
                    false,
                );
            }
        }
        // 旁路残留：nat RETURN + mangle MARK、ip rule fwmark、策略路由表
        for up in [&up1, &up2] {
            let bin_name = if up.contains(':') {
                "ip6tables"
            } else {
                "iptables"
            };
            if crate::util::look_path(bin_name).is_none() {
                continue;
            }
            for proto in ["udp", "tcp"] {
                for _ in 0..4 {
                    let (rc, _) = ipt_run(
                        bin_name,
                        &[
                            "-t".into(),
                            "mangle".into(),
                            "-D".into(),
                            "OUTPUT".into(),
                            "-d".into(),
                            up.clone(),
                            "-p".into(),
                            proto.into(),
                            "--dport".into(),
                            "53".into(),
                            "-m".into(),
                            "owner".into(),
                            "--uid-owner".into(),
                            "0".into(),
                            "-j".into(),
                            "MARK".into(),
                            "--set-mark".into(),
                            "0x51b0".into(),
                        ],
                    );
                    if rc != 0 {
                        break;
                    }
                }
                for _ in 0..4 {
                    let (rc, _) = ipt_run(
                        bin_name,
                        &[
                            "-t".into(),
                            "nat".into(),
                            "-D".into(),
                            "OUTPUT".into(),
                            "-d".into(),
                            up.clone(),
                            "-p".into(),
                            proto.into(),
                            "--dport".into(),
                            "53".into(),
                            "-m".into(),
                            "owner".into(),
                            "--uid-owner".into(),
                            "0".into(),
                            "-j".into(),
                            "RETURN".into(),
                        ],
                    );
                    if rc != 0 {
                        break;
                    }
                }
            }
        }
        let ip_bin = crate::util::look_path("ip")
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| {
                if is_exec(Path::new("/system/bin/ip")) {
                    Some("/system/bin/ip".to_string())
                } else {
                    None
                }
            });
        if let Some(ip) = ip_bin {
            for fam in ["", "-6"] {
                for _ in 0..8 {
                    let mut argv = vec![ip.clone()];
                    if !fam.is_empty() {
                        argv.push(fam.into());
                    }
                    argv.extend(["rule".into(), "show".into()]);
                    let (_, out) = run_bounded(&argv, 15, &[], true);
                    let pref = out.lines().find_map(|l| {
                        if l.contains("fwmark 0x51b0") {
                            l.split(':').next().and_then(|p| {
                                let p = p.trim();
                                if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                                    Some(p.to_string())
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        }
                    });
                    let Some(pref) = pref else { break };
                    let mut argv = vec![ip.clone()];
                    if !fam.is_empty() {
                        argv.push(fam.into());
                    }
                    argv.extend(["rule".into(), "del".into(), "pref".into(), pref]);
                    let (rc, _) = run_bounded(&argv, 15, &[], false);
                    if rc != 0 {
                        break;
                    }
                }
            }
            // 路由表只 flush 自己记录过的候选表号，绝不误清别人 VPN 的表
            if matches!(net_table.as_str(), "5199" | "5299" | "5399" | "5499") {
                for fam in ["-4", "-6"] {
                    run_bounded(
                        &[
                            ip.clone(),
                            fam.into(),
                            "route".into(),
                            "flush".into(),
                            "table".into(),
                            net_table.clone(),
                        ],
                        15,
                        &[],
                        false,
                    );
                }
            }
        }
        // sysctl 还原（白名单键 + 纯数字值）
        if let Some(text) = read_lossy(&data.join("run/sysctl.orig")) {
            for line in text.lines() {
                let Some(eq) = line.find('=') else { continue };
                let (k, v) = (&line[..eq], trim_cfg(&line[eq + 1..]));
                if !matches!(
                    k,
                    "net.core.rmem_max"
                        | "net.core.rmem_default"
                        | "net.core.wmem_max"
                        | "net.core.wmem_default"
                        | "net.core.netdev_max_backlog"
                ) {
                    continue;
                }
                if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let sp = PathBuf::from(format!("/proc/sys/{}", k.replace('.', "/")));
                let _ = std::fs::write(&sp, format!("{v}\n"));
            }
        }
    }

    // 删数据前备份用户名单与配置（随机目录 700、文件 600）
    let tmp_root = env_path("TMPDIR").unwrap_or_else(|| PathBuf::from("/data/local/tmp"));
    let bk = tmp_root.join(format!(
        "nora_adblock_backup.{}.{}",
        crate::sys::getpid_safe(),
        crate::sys::now_unix_ms()
    ));
    if std::fs::create_dir_all(&bk).is_ok() {
        chmod(&bk, 0o700);
        for f in ["user_blocklist.txt", "user_whitelist.txt", "config"] {
            let src = crate::paths::existing_data_path(data, f);
            if src.is_file() {
                let _ = copy_file(&src, &bk.join(f));
            } else if opts.legacy.join(f).is_file() {
                let _ = copy_file(&opts.legacy.join(f), &bk.join(f));
            }
            chmod(&bk.join(f), 0o600);
        }
        if bk.join("config").is_file() {
            println!(
                "名单与配置已备份到 {}（重装后可拷回 {}）",
                bk.display(),
                data.display()
            );
        }
    }

    // 最后删 DATA 与残留（路径护栏；代码目录留管理器收尾）
    let data_s = data.to_string_lossy().into_owned();
    if data_s.ends_with("/nora_adblock/data") || data_s == OLD_DATA_DIR {
        if data.is_symlink() {
            let _ = std::fs::remove_file(data);
        } else {
            let _ = std::fs::remove_dir_all(data);
        }
    }
    if opts.old_data.to_string_lossy() == OLD_DATA_DIR {
        if opts.old_data.is_symlink() {
            let _ = std::fs::remove_file(&opts.old_data);
        } else {
            let _ = std::fs::remove_dir_all(&opts.old_data);
        }
    }
    if opts.legacy != *moddir
        && opts.legacy.join("data").is_dir()
        && opts
            .legacy
            .to_string_lossy()
            .ends_with("/modules/nora_adblock")
    {
        let _ = std::fs::remove_dir_all(opts.legacy.join("data"));
    }
    // 自愈残留 + modules_update 处理（真卸载删待装更新防复活）
    let mut staging = false;
    if moddir
        .to_string_lossy()
        .ends_with("/modules_update/nora_adblock")
        && Path::new(FORMAL_MODDIR).join("module.prop").is_file()
    {
        staging = true;
    }
    let remove_marked = moddir.join("remove").is_file()
        || Path::new(FORMAL_MODDIR).join("remove").is_file()
        || Path::new(UPDATE_MODDIR).join("remove").is_file();
    if remove_marked {
        staging = false;
    }
    if !staging {
        let _ = std::fs::remove_file("/data/adb/post-fs-data.d/nora-adblock-restore.sh");
        let _ = std::fs::remove_dir_all("/data/adb/.nora_adblock_restore");
        if remove_marked {
            let _ = std::fs::remove_dir_all(UPDATE_MODDIR);
        } else if Path::new(UPDATE_MODDIR).is_dir()
            && !Path::new(UPDATE_MODDIR).join("module.prop").is_file()
        {
            let _ = std::fs::remove_dir_all(UPDATE_MODDIR);
        }
        let _ = std::fs::remove_dir_all(&opts.temproot);
    }
    let _ = std::fs::remove_file(moddir.join(".migrated"));
    let _ = std::fs::remove_file(moddir.join(".service.lock/owner"));
    let _ = std::fs::remove_dir(moddir.join(".service.lock"));
    let _ = std::fs::remove_file(moddir.join("data/run/.migrated"));
    0
}

/// uninstall 入口：停看护/守护、清全部自家链与旁路、备份名单配置、
/// 删数据目录。staging 误跑零副作用退出。
pub fn uninstall_cmd() -> i32 {
    let moddir = resolve_moddir(None);
    let data = env_path("NORA_DATA_DIR")
        .or_else(|| env_path("NORA_ADBLOCK_DIR"))
        .unwrap_or_else(|| moddir.join("data"));
    let opts = UninstallOpts {
        moddir,
        data,
        old_data: env_path("NORA_OLD_DATA_DIR").unwrap_or_else(|| PathBuf::from(OLD_DATA_DIR)),
        legacy: env_path("NORA_LEGACY_MODULE_DIR").unwrap_or_else(|| PathBuf::from(FORMAL_MODDIR)),
        temproot: env_path("NORA_TEMPROOT_DEST").unwrap_or_else(|| PathBuf::from(TEMPROOT_DEST)),
        #[cfg(test)]
        skip_system: false,
    };
    uninstall_impl(&opts)
}

// ================= action（action.sh） =================

/// Action 环境判定：MAGISK_VER 非空只认环境变量（/data/adb/ksu 可能
/// 是旧残留目录），为空才用目录存在性兜底。返回 (is_ksu, is_apatch)。
fn action_manager(ksu_env: &str, apatch_env: &str, magisk_ver: &str) -> (bool, bool) {
    let mut is_ksu = ksu_env == "true";
    let mut is_apatch = apatch_env == "true";
    if magisk_ver.is_empty() {
        if Path::new("/data/adb/ksu").is_dir() {
            is_ksu = true;
        }
        if Path::new("/data/adb/apatch").is_dir() {
            is_apatch = true;
        }
    }
    (is_ksu, is_apatch)
}
fn webui_installed() -> bool {
    let (_, out) = run_bounded(
        &["pm".into(), "list".into(), "packages".into()],
        30,
        &[],
        true,
    );
    out.lines()
        .any(|l| l.trim() == format!("package:{WEBUI_PKG}"))
}

/// r139: 待生效新版（modules_update vc != live vc）。临时 root 下
/// 管理器安装标题概率停「刷写中」不给软重启按钮（空壳对照包也停，
/// 证管理器/live 收尾问题、非包内容），Action/面板直接软重启绕开。
fn pending_update_vc(moddir: &Path) -> Option<(String, String)> {
    let live = kv_first(&read_lossy(&moddir.join("module.prop")).unwrap_or_default(), "versionCode");
    let pend = kv_first(
        &read_lossy(Path::new("/data/adb/modules_update/nora_adblock/module.prop")).unwrap_or_default(),
        "versionCode",
    );
    if !pend.is_empty() && pend != live {
        Some((live, pend))
    } else {
        None
    }
}

fn ksud_path() -> Option<PathBuf> {
    for k in ["/data/adb/ksud", "/data/adb/ksu/bin/ksud"] {
        if is_exec(Path::new(k)) {
            return Some(PathBuf::from(k));
        }
    }
    crate::util::look_path("ksud").map(PathBuf::from)
}

/// soft-reboot 入口（面板按钮/Action）：延迟 1 秒 detached 拉起
/// ksud soft-reboot，先让面板/Action 的 shell 作业正常返回收尾，
/// 不占管理器主 shell 队列。找不到 ksud 如实报错不假成功。
pub fn soft_reboot_cmd() -> i32 {
    let Some(ksud) = ksud_path() else {
        println!("error: 找不到 ksud，请在 KernelSU 管理器里选软重启");
        return 1;
    };
    let moddir = resolve_moddir(None);
    let bin = [moddir.join("nora-adblockd"), moddir.join("bin/nora-adblockd-arm64")]
        .into_iter()
        .find(|b| is_exec(b));
    // sh -c 'sleep 1; exec ksud soft-reboot'，经 --detach 关继承 fd
    spawn_detached(
        bin.as_deref(),
        &[
            "sh".into(),
            "-c".into(),
            format!("sleep 1; exec {} soft-reboot", ksud.display()),
        ],
        &[],
    );
    println!("ok soft-reboot scheduled");
    0
}

/// action 入口：Magisk 下点 Action 打开面板（KSU/APatch 用管理器
/// 自带入口）；未装 KSU WebUI 时装随包 webui.apk（大小校验后装）。
/// r139: KSU/APatch 有待生效新版时 Action 直接软重启（绕安装标题
/// 停「刷写中」不给按钮）；无待生效才提示开面板。
pub fn action_cmd() -> i32 {
    let moddir = resolve_moddir(None);
    let (is_ksu, is_apatch) =
        action_manager(&env_str("KSU"), &env_str("APATCH"), &env_str("MAGISK_VER"));
    if is_ksu || is_apatch {
        if let Some((live, pend)) = pending_update_vc(&moddir) {
            println!("新版待生效（vc {live} -> {pend}），正在软重启…（不要完整重启，临时 root 会失效）");
            return soft_reboot_cmd();
        }
        println!("没有待生效的新版。面板请在 KernelSU / APatch 管理器里打开本模块的 WebUI；刷完新版标题停「刷写中」时点 Action 即可软重启生效。");
        return 0;
    }
    if !webui_installed() && moddir.join("webui.apk").is_file() {
        let apk_dir = env_path("TMPDIR").unwrap_or_else(|| PathBuf::from("/data/local/tmp"));
        let _ = std::fs::create_dir_all(&apk_dir);
        let apk_tmp = apk_dir.join(format!("webui.{}.{}.apk", crate::sys::getpid_safe(), now()));
        let src_sz = file_size(&moddir.join("webui.apk"));
        if copy_file(&moddir.join("webui.apk"), &apk_tmp)
            && is_nonempty_file(&apk_tmp)
            && file_size(&apk_tmp) == src_sz
        {
            let (rc, out) = run_bounded(
                &[
                    "pm".into(),
                    "install".into(),
                    apk_tmp.to_string_lossy().into_owned(),
                ],
                90,
                &[],
                true,
            );
            if !out.contains("Success") && rc != 0 {
                println!("KSU WebUI 安装失败：{}", out.trim());
            }
        } else {
            println!("webui.apk 复制失败（源大小 {src_sz}），未尝试安装。");
        }
        let _ = std::fs::remove_file(&apk_tmp);
    }
    if webui_installed() {
        let (rc, _) = run_bounded(
            &[
                "/system/bin/am".into(),
                "start".into(),
                "-n".into(),
                "io.github.a13e300.ksuwebui/.WebUIActivity".into(),
                "--es".into(),
                "id".into(),
                "nora_adblock".into(),
            ],
            30,
            &[],
            false,
        );
        if rc == 0 {
            println!("正在打开面板…");
            return 0;
        }
        println!("KSU WebUI 已装但面板拉起失败，请在 KSU WebUI 里手动打开本模块。");
        1
    } else {
        println!(
            "未装 KSU WebUI，面板打不开。请手动安装：https://github.com/5ec1cff/KsuWebUIStandalone/releases"
        );
        1
    }
}

// ================= 单测 =================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nora-install-test-{}-{tag}",
            crate::sys::getpid_safe()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    fn write(p: &Path, body: &str) {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn ui_print_protocol_only_in_recovery() {
        // 管理器场景：BOOTMODE true/未传/其它值、OUTFD 任意，
        // 都不走协议（stdout 原样显示，带前缀就是 r153 的 bug）
        assert_eq!(ui_print_protocol_fd("true", "1"), None);
        assert_eq!(ui_print_protocol_fd("", "1"), None);
        assert_eq!(ui_print_protocol_fd("", "7"), None);
        assert_eq!(ui_print_protocol_fd("1", "7"), None);
        // recovery：明确 BOOTMODE=false + 真管道 fd 才走协议
        assert_eq!(ui_print_protocol_fd("false", "7"), Some(7));
        assert_eq!(ui_print_protocol_fd(" false ", " 9 "), Some(9));
        // 标准流/垃圾值不走协议
        assert_eq!(ui_print_protocol_fd("false", "1"), None);
        assert_eq!(ui_print_protocol_fd("false", "2"), None);
        assert_eq!(ui_print_protocol_fd("false", ""), None);
        assert_eq!(ui_print_protocol_fd("false", "x"), None);
    }

    #[test]
    fn official_signal_only() {
        assert_eq!(official_mode("lkm", ""), "lkm");
        assert_eq!(official_mode("built-in", ""), "built-in");
        assert_eq!(official_mode("lkm", "1"), "late-load");
        assert_eq!(official_mode("", "1"), "late-load");
        assert_eq!(official_mode("unlocked", ""), "");
        assert_eq!(official_mode("", ""), "");
    }

    #[test]
    fn watchdog_and_daemon_run_cmd_match() {
        let m = Path::new("/data/adb/modules/nora_adblock");
        // Rust 看护/wrapper（正式、update、temproot、bin 种子位）
        assert!(is_watchdog_cmd(
            "/data/adb/modules/nora_adblock/nora-adblockd watchdog",
            m
        ));
        assert!(is_watchdog_cmd(
            "/data/adb/modules_update/nora_adblock/bin/nora-adblockd-arm64 watchdog",
            m
        ));
        assert!(is_watchdog_cmd(
            "/data/adb/nora_adblock_temproot/nora-adblockd watchdog --moddir /x",
            m
        ));
        assert!(is_daemon_run_cmd(
            "/data/adb/modules/nora_adblock/nora-adblockd daemon-run /m/bin /d/daemon.log",
            m
        ));
        // 旧 shell 形态仍认
        assert!(is_watchdog_cmd("sh /data/adb/modules/nora_adblock/service.sh", m));
        assert!(is_daemon_run_cmd(
            "sh /data/adb/modules/nora_adblock/daemon-run.sh /m/bin",
            m
        ));
        // 守护本体/其它子命令/别家同名不误判
        assert!(!is_watchdog_cmd(
            "/data/adb/modules/nora_adblock/nora-adblockd --start",
            m
        ));
        assert!(!is_watchdog_cmd("/other/nora-adblockd watchdog", m));
        assert!(!is_daemon_run_cmd(
            "/data/adb/modules/nora_adblock/nora-adblockd watchdog",
            m
        ));
        assert!(!is_watchdog_cmd(
            "/data/adb/modules/nora_adblock/nora-adblockd daemon-run /x",
            m
        ));
    }

    #[test]
    fn modules_update_poison_guard() {
        let root = tmpdir("poison");
        // 无 module.prop 的 modules_update data 绝不建
        let poison = root.join("modules_update/nora_adblock/data");
        assert!(!ensure_data_dir(&poison));
        assert!(!poison.exists());
        // 真 staging（prop 在）放行
        write(
            &root.join("modules_update/nora_adblock/module.prop"),
            "id=x\n",
        );
        assert!(ensure_data_dir(&poison));
        assert!(poison.is_dir());
        // 正式目录正常建
        assert!(ensure_data_dir(&root.join("modules/nora_adblock/data")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn keep_only_preserves_rust_config() {
        let root = tmpdir("keep");
        let formal = root.join("modules/nora_adblock");
        let staging = root.join("modules_update/nora_adblock");
        write(&staging.join("module.prop"), "id=nora_adblock\n");
        write(&formal.join("data/run/.rust_config_v1"), "rust_config_v1\n");
        write(
            &formal.join("data/config"),
            "IPBLK_MODE=2\nTHEME_MODE=dark\nPANEL_BG=ocean\n",
        );
        write(&formal.join("data/lists/user_blocklist.txt"), "ads.example\n");
        write(&formal.join("data/run/.installed-vc"), "283\n");
        write(&staging.join("data/config"), "IPBLK_MODE=1\n");
        assert_eq!(install_keep_only(&staging, &formal), 0);
        let cfg = read_lossy(&staging.join("data/config")).unwrap();
        assert!(cfg.contains("IPBLK_MODE=2"), "档位不重置: {cfg}");
        assert!(cfg.contains("THEME_MODE=dark"), "主题不重置: {cfg}");
        assert_eq!(
            read_lossy(&staging.join("data/lists/user_blocklist.txt")).unwrap(),
            "ads.example\n"
        );
        assert!(staging.join("data/run/.installed-vc").is_file());
        assert!(staging.join("data/run/.rust_config_v1").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn keep_only_without_marker_skips_config() {
        let root = tmpdir("keep-nomarker");
        let formal = root.join("modules/nora_adblock");
        let staging = root.join("modules_update/nora_adblock");
        write(&staging.join("module.prop"), "id=nora_adblock\n");
        write(&formal.join("data/config"), "IPBLK_MODE=2\n");
        write(&formal.join("data/lists/user_whitelist.txt"), "ok.example\n");
        write(&staging.join("data/config"), "IPBLK_MODE=1\n");
        assert_eq!(install_keep_only(&staging, &formal), 0);
        // 无标记旧配置不拷（r107 清一次语义），用户名单照保留
        assert_eq!(
            read_lossy(&staging.join("data/config")).unwrap(),
            "IPBLK_MODE=1\n"
        );
        assert!(staging.join("data/lists/user_whitelist.txt").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_merge_preserves_values_and_tier() {
        let root = tmpdir("cfgmerge");
        let data = root.join("data");
        write(
            &data.join("config"),
            "ENABLED=1\r\nIPBLK_MODE=2\nTHEME_MODE=dark\nCAPTURE=1\nENABLED=0\n",
        );
        let seed = b"ENABLED=1\nDOT_FILTER=1\nDOH_FILTER=1\nIPBLK_MODE=1\nQUIC_MODE=1\nNEW_KEY=7\n";
        let added = merge_config(&data, seed).unwrap();
        let cfg = read_lossy(&data.join("config")).unwrap();
        assert!(cfg.contains("ENABLED=0"), "末行胜且不重置: {cfg}");
        assert!(cfg.contains("IPBLK_MODE=2"), "档位不降: {cfg}");
        assert!(cfg.contains("QUIC_MODE=2"), "派生对齐: {cfg}");
        assert!(cfg.contains("QUIC_FILTER=1"));
        assert!(cfg.contains("IPBLOCK_ENABLE=1"));
        assert!(cfg.contains("THEME_MODE=dark"));
        assert!(cfg.contains("DOT_FILTER=0"), "老用户 DOT 只补 0: {cfg}");
        assert!(cfg.contains("NEW_KEY=7"));
        assert!(!cfg.contains("CAPTURE="));
        assert!(added.iter().any(|k| k == "NEW_KEY"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn config_merge_derives_tier_from_old_quic() {
        let root = tmpdir("cfgquic");
        let data = root.join("data");
        write(&data.join("config"), "QUIC_MODE=2\nQUIC_FILTER=1\n");
        let seed = b"IPBLK_MODE=1\nQUIC_MODE=1\n";
        merge_config(&data, seed).unwrap();
        let cfg = read_lossy(&data.join("config")).unwrap();
        assert!(
            cfg.contains("IPBLK_MODE=2"),
            "旧 QUIC_MODE 派生不降档: {cfg}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_missing_lines_appends_only() {
        let root = tmpdir("mergelines");
        let dst = root.join("safety.txt");
        write(&dst, "# mine\nKeep.Example.\n");
        let n = merge_missing_lines(
            b"# seed\nkeep.example\nnew.example\nNEW.example\n",
            &dst,
            "# merged",
        )
        .unwrap();
        assert_eq!(n, 1);
        let body = read_lossy(&dst).unwrap();
        assert!(body.contains("Keep.Example."));
        assert!(body.contains("new.example"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn migrate_salvages_small_and_guards_old() {
        let root = tmpdir("migrate");
        let new_data = root.join("modules/nora_adblock/data");
        let old = root.join("old_data");
        let legacy = root.join("modules/nora_adblock");
        write(&old.join("config"), "IPBLK_MODE=2\n");
        write(&old.join("run/.r27_dns_capture_migrated"), "");
        write(&old.join("lists/user_blocklist.txt"), &"x".repeat(2_000_000));
        write(&legacy.join("data/app_rules.tsv"), "com.a\t1\n");
        write(&new_data.join("lists/user_whitelist.txt"), "mine.example\n");
        write(&old.join("lists/user_whitelist.txt"), "old.example\n");
        assert_eq!(migrate_data(&new_data, &old, &legacy), 0);
        assert_eq!(
            read_lossy(&new_data.join("config")).unwrap(),
            "IPBLK_MODE=2\n"
        );
        assert!(new_data.join("run/.r27_dns_capture_migrated").is_file());
        assert!(new_data.join("app_rules.tsv").is_file());
        // 过大文件放弃、目标已有不覆盖
        assert!(!new_data.join("lists/user_blocklist.txt").is_file());
        assert_eq!(
            read_lossy(&new_data.join("lists/user_whitelist.txt")).unwrap(),
            "mine.example\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn root_mode_official_wins_over_choice() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tmpdir("rootmode");
        let data = root.join("data");
        write(&data.join("run/root_mode.user"), "permanent\n");
        std::env::set_var("KSU_RUNTIME_MODE", "late-load");
        std::env::remove_var("KSU_LATE_LOAD");
        let rm = detect_root_mode(&data);
        std::env::remove_var("KSU_RUNTIME_MODE");
        assert_eq!(rm.mode, "jailbreak");
        assert_eq!(rm.official, "late-load");
        assert_eq!(rm.reason, "ksu_official_late_load");
        let state = read_lossy(&data.join("run/root_mode.state")).unwrap_or_default();
        if !state.is_empty() {
            assert!(state.contains("root_mode=jailbreak"));
            assert!(state.contains("root_info_v=5"));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_staging_guard_and_chain_parse() {
        let root = tmpdir("unstage");
        let staging = root.join("modules_update/nora_adblock");
        let formal = root.join("modules/nora_adblock");
        write(&formal.join("module.prop"), "id=nora_adblock\n");
        write(&staging.join("data/config"), "ENABLED=1\n");
        assert!(uninstall_staging_guard(&staging));
        write(&formal.join("remove"), "");
        assert!(!uninstall_staging_guard(&staging));
        assert!(!uninstall_staging_guard(&formal));
        // 跳转行解析 + token 白名单
        assert_eq!(
            parse_jump_delete(
                "-A OUTPUT -p udp --dport 53 -j NORA_ADBLOCK",
                "NORA_ADBLOCK"
            ),
            Some(vec![
                "OUTPUT".into(),
                "-p".into(),
                "udp".into(),
                "--dport".into(),
                "53".into(),
                "-j".into(),
                "NORA_ADBLOCK".into()
            ])
        );
        assert!(parse_jump_delete("-A OUTPUT -j NORA_ADBLOCK; rm -rf /", "NORA_ADBLOCK").is_none());
        assert!(parse_jump_delete("-A OUTPUT -j OTHER", "NORA_ADBLOCK").is_none());
        assert_eq!(
            parse_nora_chains("-N NORA_AD_IP\n-N OTHER\n-A OUTPUT -j NORA_AD_IP\n"),
            vec!["NORA_AD_IP".to_string()]
        );
        assert!(is_bucket_chain("NORA_AD_IP_a1f", "NORA_AD_IP"));
        assert!(!is_bucket_chain("NORA_AD_IP_x1f", "NORA_AD_IP"));
        assert_eq!(safe_chain_name("BAD;CHAIN", "NORA_AD_IP"), "NORA_AD_IP");
        assert_eq!(safe_upstream("223.5.5.5", "1.1.1.1"), "223.5.5.5");
        assert_eq!(safe_upstream("evil;id", "1.1.1.1"), "1.1.1.1");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uninstall_backs_up_and_deletes_data() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tmpdir("uninstall");
        let moddir = root.join("modules/nora_adblock");
        let data = moddir.join("data");
        write(&moddir.join("module.prop"), "id=nora_adblock\n");
        write(&data.join("config"), "IPBLK_MODE=2\n");
        write(&data.join("lists/user_blocklist.txt"), "ads.example\n");
        let tmp = root.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("TMPDIR", &tmp);
        let opts = UninstallOpts {
            moddir: moddir.clone(),
            data: data.clone(),
            old_data: root.join("nope"),
            legacy: moddir.clone(),
            temproot: root.join("temproot"),
            skip_system: true,
        };
        assert_eq!(uninstall_impl(&opts), 0);
        std::env::remove_var("TMPDIR");
        assert!(!data.exists(), "data 目录已删");
        assert!(moddir.join("module.prop").is_file(), "代码目录留管理器收尾");
        // 备份在 TMPDIR 下随机目录
        let mut found = false;
        for e in std::fs::read_dir(&tmp).unwrap().flatten() {
            if e.path().join("config").is_file() {
                found = true;
                assert_eq!(
                    read_lossy(&e.path().join("user_blocklist.txt")).unwrap(),
                    "ads.example\n"
                );
            }
        }
        assert!(found, "名单与配置已备份");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn action_manager_magisk_ignores_residue_dirs() {
        // MAGISK_VER 非空时不认残留目录（本机无 /data/adb 也成立）
        assert_eq!(action_manager("", "", "27.0"), (false, false));
        assert_eq!(action_manager("true", "", "27.0"), (true, false));
        assert_eq!(action_manager("", "true", ""), (false, true));
    }

    #[test]
    fn temproot_install_copies_and_keeps_data() {
        let root = tmpdir("temproot");
        let selfdir = root.join("pkg");
        let dest = root.join("nora_adblock_temproot");
        write(
            &selfdir.join("module.prop"),
            "id=nora_adblock\nversion=1.6.0\n",
        );
        write(&selfdir.join("service.sh"), "#!/bin/sh\n");
        write(&selfdir.join("adblock.sh"), "#!/bin/sh\n");
        write(&selfdir.join("data/config"), "IPBLK_MODE=1\n");
        write(
            &selfdir.join("bin/nora-adblockd-arm64"),
            "#!/bin/sh\necho 1.6.0\n",
        );
        chmod(&selfdir.join("bin/nora-adblockd-arm64"), 0o755);
        write(&dest.join("data/config"), "IPBLK_MODE=2\nTHEME_MODE=dark\n");
        let tr = TempRoot {
            selfdir: selfdir.clone(),
            dest: dest.clone(),
            uid_override: Some(0),
            skip_start: true,
        };
        assert_eq!(tr.do_install(), 0);
        assert!(is_exec(&dest.join("nora-adblockd")));
        assert!(dest.join("service.sh").is_file());
        let cfg = read_lossy(&dest.join("data/config")).unwrap();
        assert!(cfg.contains("IPBLK_MODE=2"), "temproot 数据不重置: {cfg}");
        assert!(cfg.contains("THEME_MODE=dark"));
        // 非 root 拒绝
        let tr2 = TempRoot {
            selfdir,
            dest,
            uid_override: Some(1000),
            skip_start: true,
        };
        assert_eq!(tr2.do_install(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn install_impl_upgrade_preserves_config_and_cleans_bak() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = tmpdir("install");
        let formal = root.join("modules/nora_adblock");
        let staging = root.join("modules_update/nora_adblock");
        // 旧模块：Rust 配置档位 2 + 主题 + 用户名单 + .bak 垃圾
        write(
            &formal.join("module.prop"),
            "id=nora_adblock\nversion=1.6.0\nversionCode=282\n",
        );
        write(&formal.join("data/run/.rust_config_v1"), "rust_config_v1\n");
        write(&formal.join("data/run/.installed-vc"), "282\n");
        write(
            &formal.join("data/config"),
            "ENABLED=1\nIPBLK_MODE=2\nTHEME_MODE=dark\nPANEL_BG=ocean\n",
        );
        write(&formal.join("data/lists/user_blocklist.txt"), "mine.example\n");
        write(&formal.join("data/run/config.bak"), "junk\n");
        write(&formal.join("data/run/blocklist.txt.bak"), "junk\n");
        // 新包 staging：种子 + 脚本 + 假二进制（ELF64/aarch64 头 + parse-rules）
        write(
            &staging.join("module.prop"),
            "id=nora_adblock\nversion=1.6.0\nversionCode=283\n",
        );
        for s in REQUIRED_SCRIPTS {
            write(&staging.join(s), "#!/bin/sh\n");
        }
        for sf in SEED_FILES {
            let body = match sf {
                "config" => "ENABLED=1\nIPBLK_MODE=1\nDOT_FILTER=1\nNEW_KEY=7\n",
                "rule_sources.txt" => {
                    "block https://rules.1006.ccwu.cc/rules/blacklist.txt relay\n"
                }
                _ => "# seed\nseed.example\n",
            };
            write(&staging.join("data").join(sf), body);
        }
        let mut bin = vec![0u8; 1_100_000];
        bin[0..4].copy_from_slice(b"\x7fELF");
        bin[4] = 2;
        bin[18..20].copy_from_slice(&183u16.to_le_bytes());
        bin[100..111].copy_from_slice(b"parse-rules");
        std::fs::create_dir_all(staging.join("bin")).unwrap();
        std::fs::write(staging.join("bin/nora-adblockd-arm64"), &bin).unwrap();
        // customize 保留段先跑（真实流程）
        assert_eq!(install_keep_only(&staging, &formal), 0);
        std::env::set_var("KSU_RUNTIME_MODE", "lkm");
        std::env::remove_var("KSU_LATE_LOAD");
        let opts = InstallOpts {
            modpath: staging.clone(),
            data: None,
            formal: formal.clone(),
            old_data: root.join("old_data"),
            arch: "arm64-v8a".into(),
            skip_exec_check: true,
        };
        let rc = install_impl(&opts);
        std::env::remove_var("KSU_RUNTIME_MODE");
        assert_eq!(rc, 0);
        let data = staging.join("data");
        let cfg = read_lossy(&data.join("config")).unwrap();
        assert!(cfg.contains("IPBLK_MODE=2"), "升级档位不重置: {cfg}");
        assert!(cfg.contains("THEME_MODE=dark"), "主题不重置: {cfg}");
        assert!(cfg.contains("PANEL_BG=ocean"));
        assert!(cfg.contains("CLOUD_INTERVAL_HOURS=12"), "缺失键补齐: {cfg}");
        assert!(cfg.contains("DOT_FILTER=0"), "老用户 DOT 不静默开: {cfg}");
        assert_eq!(
            read_lossy(&data.join("lists/user_blocklist.txt")).unwrap(),
            "mine.example\n"
        );
        assert!(!data.join("run/config.bak").exists(), ".bak 已清");
        assert!(!formal.join("data/run/blocklist.txt.bak").exists());
        assert!(data.join("run/.rust_config_v1").is_file());
        assert!(data.join("run/rules_sync.state").is_file());
        assert!(staging.join("nora-adblockd").is_file(), "二进制落位");
        let log = read_lossy(&data.join("log/install.log")).unwrap();
        assert!(log.contains("升级安装"), "升级文案: {log}");
        assert!(log.contains("root 模式自动识别: lkm"), "官方信号: {log}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn post_fs_data_writes_stage_and_clears_caches() {
        let root = tmpdir("postfs");
        let moddir = root.join("modules/nora_adblock");
        let data = moddir.join("data");
        write(&moddir.join("module.prop"), "id=nora_adblock\n");
        write(&moddir.join("service.sh"), "#!/bin/sh\n");
        write(&data.join("config"), "ENABLED=1\n");
        write(&data.join("run/.panel_core.cache"), "stale\n");
        write(&data.join("run/.maintain-stop"), "1 2\n");
        write(&data.join("run/.restart.lock/pid"), "999999\n");
        let opts = PostFsOpts {
            moddir: moddir.clone(),
            data: data.clone(),
            old_data: root.join("old_data"),
            formal: moddir.clone(),
            skip_spawn: true,
        };
        assert_eq!(post_fs_data_impl(&opts), 0);
        assert!(data.join("run/.boot_stage").is_file());
        assert!(!data.join("run/.panel_core.cache").exists());
        assert!(!data.join("run/.maintain-stop").exists());
        assert!(!data.join("run/.restart.lock").exists(), "死锁已清");
        // remove 标记在直接退出
        write(&moddir.join("remove"), "");
        write(&data.join("run/.panel_core.cache"), "stale\n");
        assert_eq!(post_fs_data_impl(&opts), 0);
        assert!(data.join("run/.panel_core.cache").exists(), "remove 时不动");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wildcard_and_version_helpers() {
        assert!(wildcard_match("*.bak", "config.bak"));
        assert!(wildcard_match("probe_*.txt", "probe_a.txt"));
        assert!(!wildcard_match("*.bak", "config.txt"));
        assert!(version_like("1.6.0"));
        assert!(!version_like("error: boom"));
        assert!(permission_like("Permission denied"));
        assert!(!permission_like("segfault"));
    }
}
