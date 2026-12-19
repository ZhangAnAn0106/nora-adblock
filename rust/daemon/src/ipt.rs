//! iptables execution layer, port of Go main.go plumbing: 5s command
//! timeout, "-w 5" injection, IPv6 capability probe/degradation (r80),
//! ensureChain/ensureHook, applyRules/applyFamily/verify, clearRules,
//! chainsGone, chainHooked self-heal probe.
use crate::config::Config;
use crate::rules::*;
use crate::util::{basename, go_list_str, go_quote};
use nora_adblock_engine::app::AppRuleMode;
use nora_adblock_engine::AppRuleEntry;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

// r139: -w 5 等 xtables 锁最长 5s，命令超时必须大于它。旧版同为
// 5s，锁竞争时命令在锁等待中被 SIGKILL（signal: killed、stderr 空），
// 链建一半又触发 rebuilding 循环，与 ipblk 灌装互相踩锁（diag1659）。
pub const CMD_TIMEOUT: Duration = Duration::from_secs(12);
static APPLY_MU: Mutex<()> = Mutex::new(());
/// r175: 本轮 apply 是否撞 xtables 锁。诊断1713(vivo临时root):
/// ipblk restore 长时间持锁时, daemon 逐条 exec 每条等满5s失败
/// 还不中止, verify 再逐条烧一遍, 整族重建再烧一遍, applying
/// 挂数分钟链半建。撞锁即中止本轮快速失败, 不重建, 自愈退避
/// 后重试; 永久root锁极少被占, 只在锁错误时行为变化。
static APPLY_LOCK_HIT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// r177: 只在 apply 进行中记锁。r175 只在 run_set/verify 两处
/// note, ensure_chain/caps/hook 全绕过, 开机链不存在时第一接触
/// 就短路, 中止从未生效, 每族逐条 -w5 烧 ~170s。现 exec_cmd
/// 统一记, 面板/自检读链撞锁不置位防误退避。
static APPLY_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// r194: filter 表被 xkernel 直写打坏时 iptables 恒 signal 6
/// abort (诊断2311)。与撞锁同级 fail-fast: 本轮 apply 立即
/// 中止剩余逐条/verify/重建, 自愈退避 300s, 不再 36s 烧
/// maint 线程拖卡网络。apply_lock_hit() 统一含 abort, 各
/// 调用点 (中止/不重建/退避) 自动同口径。
static APPLY_ABORT_HIT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub fn apply_lock_hit() -> bool {
    APPLY_LOCK_HIT.load(std::sync::atomic::Ordering::SeqCst)
}
pub fn apply_abort_hit() -> bool {
    APPLY_ABORT_HIT.load(std::sync::atomic::Ordering::SeqCst)
}
fn note_lock_hit(out: &[u8]) -> bool {
    if APPLY_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)
        && String::from_utf8_lossy(out).contains("xtables lock")
    {
        APPLY_LOCK_HIT.store(true, std::sync::atomic::Ordering::SeqCst);
        true
    } else {
        false
    }
}

#[derive(Debug)]
pub struct CmdError {
    pub msg: String, // Go %v of the error: "exit status 1" / "signal: killed" / spawn error
}
impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

fn iptables_wait_args(bin: &str, args: &[String]) -> Vec<String> {
    let base = basename(bin);
    if base != "iptables" && base != "ip6tables" {
        return args.to_vec();
    }
    if args.len() < 2 || args[0] != "-w" || !args[1].starts_with('-') {
        return args.to_vec();
    }
    let mut out = vec!["-w".to_string(), "5".to_string()];
    out.extend(args[1..].iter().cloned());
    out
}

/// Run with timeout; returns (combined-or-stdout bytes, result).
/// mode: 0 = discard output (Run), 1 = stdout only (Output),
/// 2 = stdout+stderr merged (CombinedOutput).
/// r180: iptables 跨进程上限。r179 上限只是单进程内存计数,
/// daemon/panel/ipblk/watchdog/diag 各子命令进程各有 4 个槽,
/// 临时root软重启后仍堆 283 个 load76。现 2 个 flock 槽文件
/// 全机共用 (含临时root/永久root 两数据目录, 统一放 /data/adb),
/// 拿不到槽的调用方在 Rust 里等, 等满预算直接中止不 spawn,
/// pidof iptables 恒 <=2 (旧版残留靠 reap 清)。flock 随进程
/// 死亡自动释放, 软重启/强杀不留死锁。永久root命令快, 2 槽
/// 足够 v4/v6 并行读, 判定口径不变。
pub struct IptSlot {
    _gate: Option<std::fs::File>,
}
pub fn is_ipt_bin(bin: &str) -> bool {
    matches!(
        basename(bin),
        "iptables" | "ip6tables" | "iptables-restore" | "ip6tables-restore"
    )
}
fn gate_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("NORA_IPT_GATE_DIR") {
        if !d.is_empty() {
            return std::path::PathBuf::from(d);
        }
    }
    let adb = std::path::PathBuf::from("/data/adb");
    if adb.is_dir() {
        return adb;
    }
    std::env::temp_dir()
}
fn try_flock(path: &std::path::Path) -> Option<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(path)
        .ok()?;
    let r = unsafe { crate::sys::flock(f.as_raw_fd(), crate::sys::LOCK_EX | crate::sys::LOCK_NB) };
    if r == 0 { Some(f) } else { None }
}
/// 等槽预算内拿到跨进程槽; None = 撞锁中止 (调用方不得 spawn)。
/// 门控文件打不开 (非 root 沙箱等) 时 fail-open 只靠 xtables
/// 自身锁, 不因门控故障断拦截。
pub fn ipt_slot_wait(wait: Duration) -> Option<IptSlot> {
    let dir = gate_dir();
    let paths: Vec<std::path::PathBuf> = (0..2)
        .map(|i| dir.join(format!("nora_adblock.ipt_gate{i}.lock")))
        .collect();
    // r181: 门控文件打不开不再 fail-open。r180 真机仍数百个
    // iptables: fail-open 时每个进程都以为自己有槽, 上限形同
    // 虚设。先换数据目录再试 (SELinux/权限差异时至少同轨进程
    // 共用一把门), 全打不开就 fail-closed 中止 spawn 并记日志,
    // 宁可本轮不装规则也不堆进程拖死整机。
    if std::fs::OpenOptions::new().create(true).write(true).open(&paths[0]).is_err() {
        let alt = crate::paths::data_dir();
        let _ = std::fs::create_dir_all(&alt);
        let alt_paths: Vec<std::path::PathBuf> = (0..2)
            .map(|i| alt.join(format!("run/.ipt_gate{i}.lock")))
            .collect();
        if std::fs::OpenOptions::new().create(true).write(true).open(&alt_paths[0]).is_err() {
            crate::logf!("iptables gate unavailable ({} and {} unwritable): aborting spawn, not stacking processes",
                paths[0].display(), alt_paths[0].display());
            return None;
        }
        return ipt_slot_wait_paths(&alt_paths, wait);
    }
    ipt_slot_wait_paths(&paths, wait)
}
fn ipt_slot_wait_paths(paths: &[std::path::PathBuf], wait: Duration) -> Option<IptSlot> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        for path in paths {
            if let Some(f) = try_flock(path) {
                return Some(IptSlot { _gate: Some(f) });
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}
pub fn ipt_slot() -> Option<IptSlot> {
    ipt_slot_wait(Duration::from_secs(10))
}
/// apply/clear 跨进程单飞 (r180): APPLY_MU 只管单进程线程,
/// 软重启后旧守护/新守护/看护清链可同时 apply 互相踩。
/// flock 等最多 20s, 仍忙返回 None 由调用方中止本轮。
pub fn apply_single_flight() -> Option<std::fs::File> {
    let path = gate_dir().join("nora_adblock.ipt_apply.lock");
    if std::fs::OpenOptions::new().create(true).write(true).open(&path).is_err() {
        // fail-open: 门控文件不可用不挡 apply (沙箱/权限异常)
        return std::fs::File::open("/dev/null").ok();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(f) = try_flock(&path) {
            return Some(f);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// r181 旧代进程接管。r173-r180 每版真机都"没修好"的共同
/// 嫌疑: 临时root软重启不清原生 root 进程, 旧版 watchdog/
/// daemon-run/daemon 还活着继续用旧代码 spawn iptables (无
/// 门控), 新版门控管不到旧进程; .service.lock 在数据目录,
/// temproot 轨与 modules 轨数据目录不同, 两代看护互不排斥。
/// 修法: 新看护先抢全机 flock (旧代码不抢这把锁, 能抢到即
/// 证明没有新代码看护在跑), 再杀掉其它代的看护/wrapper/
/// 守护 (排除自己与祖先链), 最后清 iptables 风暴。并发的
/// 两个新看护只有一个抢到锁, 另一个直接退出不杀人。
pub enum WatchdogTakeover {
    /// 已是唯一新看护, guard 须持有到看护退出
    Acquired(Option<std::fs::File>),
    /// 已有新代码看护在跑, 本进程应退出
    HeldByNew,
}
fn proc_argv(pid: i32) -> Vec<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    raw.split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}
fn proc_ppid(pid: i32) -> i32 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')')
        .and_then(|x| x.1.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
        .unwrap_or(0)
}
fn self_and_ancestors() -> std::collections::HashSet<i32> {
    let mut set = std::collections::HashSet::new();
    let mut pid = std::process::id() as i32;
    for _ in 0..32 {
        if pid <= 1 || !set.insert(pid) {
            break;
        }
        pid = proc_ppid(pid);
    }
    set
}
/// 是否旧代长驻进程: 自家二进制的 watchdog/daemon-run/--start,
/// 或自家 service.sh/daemon-run.sh 的 sh。只认带 nora_adblock
/// 路径的, 不碰别人。deleted_only 时只认 exe 已被替换的。
fn is_stale_generation(pid: i32, deleted_only: bool) -> bool {
    let argv = proc_argv(pid);
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    stale_argv_match(&argv, exe.ends_with(" (deleted)"), deleted_only)
}
fn stale_argv_match(argv: &[String], exe_deleted: bool, deleted_only: bool) -> bool {
    if argv.len() < 2 {
        return false;
    }
    if deleted_only && !exe_deleted {
        return false;
    }
    let a0 = &argv[0];
    let ours_bin = a0.contains("nora_adblock") && basename(a0).starts_with("nora-adblockd");
    if ours_bin && matches!(argv[1].as_str(), "watchdog" | "daemon-run" | "--start" | "service") {
        return true;
    }
    let ours_sh = (a0.ends_with("/sh") || a0 == "sh")
        && argv[1].contains("nora_adblock")
        && (argv[1].ends_with("/service.sh") || argv[1].ends_with("/daemon-run.sh"));
    ours_sh
}
/// 杀其它代长驻进程 (TERM 等 2s 再 KILL), 返回杀掉个数。
/// deleted_only=true 只杀 exe 已替换的 (守护启动接管用, 不误
/// 杀同版健康守护); false 全杀其它代 (看护接管/安装期用,
/// 调用方须已确认自己是新一代)。
pub fn kill_stale_generations(deleted_only: bool) -> usize {
    let keep = self_and_ancestors();
    let mut victims: Vec<i32> = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if keep.contains(&pid) {
                continue;
            }
            if is_stale_generation(pid, deleted_only) {
                victims.push(pid);
            }
        }
    }
    if victims.is_empty() {
        return 0;
    }
    crate::logf!("takeover: stopping {} stale-generation process(es) {:?} (soft reboot does not kill old daemon/watchdog)",
        victims.len(), victims);
    for pid in &victims {
        unsafe { crate::sys::kill(*pid, crate::sys::SIGTERM) };
    }
    for _ in 0..20 {
        if victims.iter().all(|p| !std::path::Path::new(&format!("/proc/{p}")).exists()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut killed = 0;
    for pid in &victims {
        if std::path::Path::new(&format!("/proc/{pid}")).exists() {
            unsafe { crate::sys::kill(*pid, crate::sys::SIGKILL) };
        }
        killed += 1;
    }
    killed
}
pub fn watchdog_takeover() -> WatchdogTakeover {
    let path = gate_dir().join("nora_adblock.watchdog.lock");
    let guard = if std::fs::OpenOptions::new().create(true).write(true).open(&path).is_ok() {
        match try_flock(&path) {
            Some(f) => Some(f),
            None => return WatchdogTakeover::HeldByNew,
        }
    } else {
        // 锁文件不可用: 只杀 exe 已替换的旧代, 不全杀防并发 churn
        kill_stale_generations(true);
        reap_orphan_iptables();
        return WatchdogTakeover::Acquired(None);
    };
    kill_stale_generations(false);
    reap_orphan_iptables();
    WatchdogTakeover::Acquired(guard)
}

fn exec_cmd(bin: &str, args: &[String], mode: u8) -> (Vec<u8>, Result<(), CmdError>) {
    exec_cmd_stdin(bin, args, mode, None)
}

/// r207: exec_cmd + stdin 喂入 (iptables-restore 整链批量
/// 下发用)。门控槽/CMD_TIMEOUT/撞锁与 abort 记位与 exec_cmd
/// 完全同口径, 只是多一条 stdin 写线程。
fn exec_cmd_stdin(bin: &str, args: &[String], mode: u8, stdin_data: Option<&[u8]>) -> (Vec<u8>, Result<(), CmdError>) {
    let _slot = if is_ipt_bin(bin) {
        match ipt_slot() {
            Some(g) => Some(g),
            None => {
                // r180 撞门控中止: 不 spawn, 错误带 xtables lock
                // 让 apply 走撞锁中止+退避, 不逐条续烧。
                if APPLY_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) {
                    APPLY_LOCK_HIT.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let msg = b"xtables lock: iptables gate busy (r180 single-flight abort)\n".to_vec();
                return (if mode == 2 { msg } else { Vec::new() },
                        Err(CmdError { msg: "exit status 4".into() }));
            }
        }
    } else { None };
    let args = iptables_wait_args(bin, args);
    let mut cmd = Command::new(bin);
    cmd.args(&args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    // r177: iptables 系 stderr 恒捕获 (mode0/1 原丢弃, 锁信息
    // 物理拿不到); 只 mode2 并入返回, 其余仅供记锁。
    // r207: restore 同口径 (撞锁/abort 判定靠 stderr)。
    let ipt_bin = is_ipt_bin(bin);
    match mode {
        0 => {
            cmd.stdout(Stdio::null());
            if ipt_bin { cmd.stderr(Stdio::piped()); } else { cmd.stderr(Stdio::null()); }
        }
        1 => {
            cmd.stdout(Stdio::piped());
            if ipt_bin { cmd.stderr(Stdio::piped()); } else { cmd.stderr(Stdio::null()); }
        }
        _ => {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // Go exec error shape: `exec: "iptables": executable file not
            // found in $PATH` / fork/exec ...: <errno string>.
            let msg = if e.kind() == std::io::ErrorKind::NotFound && !bin.contains('/') {
                format!("exec: {}: executable file not found in $PATH", go_quote(bin))
            } else {
                format!("fork/exec {bin}: {}", crate::sys::err_str(&e))
            };
            return (Vec::new(), Err(CmdError { msg }));
        }
    };
    // r207: stdin 写线程 (restore 输入几 KB~几十 KB, 子进程
    // 边读边提交; 同步写可能与 stdout/stderr 排水互等死锁)。
    // 写完关 stdin 让 restore 见 EOF 提交; 子进程早退时
    // write 报 EPIPE 忽略, 成败以退出状态为准。
    let stdin_thread = match (child.stdin.take(), stdin_data) {
        (Some(mut si), Some(data)) => {
            let data = data.to_vec();
            Some(std::thread::spawn(move || {
                let _ = si.write_all(&data);
                let _ = si.flush();
            }))
        }
        _ => None,
    };
    // Drain pipes on threads so a chatty command cannot deadlock.
    let mut out_thread = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            b
        })
    });
    let mut err_thread = child.stderr.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            b
        })
    });
    let deadline = std::time::Instant::now() + CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    break child.wait().ok();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break None,
        }
    };
    if let Some(t) = stdin_thread {
        let _ = t.join();
    }
    let mut out = out_thread.take().and_then(|t| t.join().ok()).unwrap_or_default();
    let err_bytes = err_thread.take().and_then(|t| t.join().ok()).unwrap_or_default();
    note_lock_hit(&err_bytes);
    if APPLY_ACTIVE.load(std::sync::atomic::Ordering::SeqCst)
        && matches!(status, Some(st) if {
            use std::os::unix::process::ExitStatusExt;
            st.signal() == Some(6)
        })
    {
        APPLY_ABORT_HIT.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    if mode == 2 {
        out.extend(err_bytes);
    }
    match status {
        Some(st) if st.success() => (out, Ok(())),
        Some(st) => {
            use std::os::unix::process::ExitStatusExt;
            let msg = if let Some(sig) = st.signal() {
                // Go: "signal: killed" for SIGKILL (timeout), else name.
                let name = match sig {
                    9 => "killed".to_string(),
                    15 => "terminated".to_string(),
                    2 => "interrupt".to_string(),
                    n => format!("signal {n}"),
                };
                format!("signal: {name}")
            } else {
                format!("exit status {}", st.code().unwrap_or(1))
            };
            (out, Err(CmdError { msg }))
        }
        None => (out, Err(CmdError { msg: "wait failed".into() })),
    }
}

pub fn exec_run(bin: &str, args: &[String]) -> Result<(), CmdError> {
    exec_cmd(bin, args, 0).1
}
pub fn exec_output(bin: &str, args: &[String]) -> (Vec<u8>, Result<(), CmdError>) {
    exec_cmd(bin, args, 1)
}
pub fn exec_combined(bin: &str, args: &[String]) -> (Vec<u8>, Result<(), CmdError>) {
    exec_cmd(bin, args, 2)
}
pub fn run_cmd(bin: &str, args: &[String]) -> Result<(), CmdError> {
    exec_run(bin, args)
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

pub fn iptables_bins() -> Vec<String> {
    let mut bins = Vec::new();
    for b in ["iptables", "ip6tables"] {
        if crate::util::look_path(b).is_some() {
            bins.push(b.to_string());
        }
    }
    bins
}

pub fn nfqueue_available() -> bool {
    let p = "/proc/net/netfilter/nfnetlink_queue";
    if std::path::Path::new(p).exists() {
        return true;
    }
    for m in ["nfnetlink_queue", "nfnetlink"] {
        let _ = exec_run("modprobe", &s(&[m]));
        if std::path::Path::new(p).exists() {
            return true;
        }
    }
    false
}

// ---- IPv6 caps (r80) ----
#[derive(Clone, Copy, Debug)]
pub struct FamilyCaps {
    pub mangle: bool,
    pub filter: bool,
    pub nfqueue_mangle: bool,
    pub nfqueue_filter: bool,
    pub owner_mangle: bool,
    pub owner_filter: bool,
    pub mark_mangle: bool,
    pub mark_filter: bool,
    pub connmark_mangle: bool,
    pub connmark_filter: bool,
    pub connmark_target: bool,
    pub mark_target: bool,
    pub reject: bool,
    /// `! -d` 否定目的地: 不支持时 5353/5355 生成无否定版照常
    /// 入队 (handler 放行组播), 判定不丢, 不算 degraded。
    pub neg_dst: bool,
    /// r166 xt_multiport: 合并多端口规则; 不支持回退逐端口,
    /// 不算 degraded (判定口径不变)。
    pub multiport: bool,
    /// r170 xt_connbytes: SNI/QUIC 队列只判连接前 N 包; 不支持
    /// 回退无限制旧形态, 不算 degraded (判定口径不变, 只是慢)。
    pub connbytes_mangle: bool,
    pub connbytes_filter: bool,
    /// r202 xt_string: 无 connbytes 时全端口 TCP 预筛 hello;
    /// 不支持维持端口表, 不算 degraded。
    pub string_mangle: bool,
}

pub fn all_family_caps() -> FamilyCaps {
    FamilyCaps {
        mangle: true,
        filter: true,
        nfqueue_mangle: true,
        nfqueue_filter: true,
        owner_mangle: true,
        owner_filter: true,
        mark_mangle: true,
        mark_filter: true,
        connmark_mangle: true,
        connmark_filter: true,
        connmark_target: true,
        mark_target: true,
        reject: true,
        neg_dst: true,
        multiport: false,
        connbytes_mangle: false,
        connbytes_filter: false,
        string_mangle: false,
    }
}

impl FamilyCaps {
    pub fn table_ok(&self, table: &str) -> bool {
        if table == "filter" {
            self.filter
        } else {
            self.mangle
        }
    }
    pub fn degraded_names(&self) -> Vec<&'static str> {
        let feats: [(&str, bool); 13] = [
            ("mangle-table", self.mangle),
            ("filter-table", self.filter),
            ("nfqueue-mangle", self.nfqueue_mangle),
            ("nfqueue-filter", self.nfqueue_filter),
            ("owner-mangle", self.owner_mangle),
            ("owner-filter", self.owner_filter),
            ("mark-mangle", self.mark_mangle),
            ("mark-filter", self.mark_filter),
            ("connmark-mangle", self.connmark_mangle),
            ("connmark-filter", self.connmark_filter),
            ("connmark-target", self.connmark_target),
            ("mark-target", self.mark_target),
            ("reject", self.reject),
        ];
        feats.iter().filter(|(_, ok)| !ok).map(|(n, _)| *n).collect()
    }
}

pub fn rule_feature_gap(table: &str, args: &[String], c: &FamilyCaps) -> &'static str {
    if !c.table_ok(table) {
        return if table == "filter" { "filter-table" } else { "mangle-table" };
    }
    let filter = table == "filter";
    for i in 0..args.len().saturating_sub(1) {
        let (a, b) = (args[i].as_str(), args[i + 1].as_str());
        match (a, b) {
            ("-m", "owner") => {
                if filter && !c.owner_filter {
                    return "owner-filter";
                }
                if !filter && !c.owner_mangle {
                    return "owner-mangle";
                }
            }
            ("-m", "mark") => {
                if filter && !c.mark_filter {
                    return "mark-filter";
                }
                if !filter && !c.mark_mangle {
                    return "mark-mangle";
                }
            }
            ("-m", "connmark") => {
                if filter && !c.connmark_filter {
                    return "connmark-filter";
                }
                if !filter && !c.connmark_mangle {
                    return "connmark-mangle";
                }
            }
            ("-j", "NFQUEUE") => {
                if filter && !c.nfqueue_filter {
                    return "nfqueue-filter";
                }
                if !filter && !c.nfqueue_mangle {
                    return "nfqueue-mangle";
                }
            }
            ("-m", "multiport") if !c.multiport => return "multiport",
            ("-m", "string") if !c.string_mangle => return "string",
            // r170: connbytes 故意不设 gap——生成侧只在 caps true
            // 时加 match, 丢规则等于关 SNI/QUIC 判定。
            ("-j", "CONNMARK") if !c.connmark_target => return "connmark-target",
            ("-j", "MARK") if !c.mark_target => return "mark-target",
            ("-j", "REJECT") if !c.reject => return "reject",
            ("!", "-d") if !c.neg_dst => return "negated-dst",
            _ => {}
        }
    }
    ""
}

/// r200: REJECT target 不支持时改写 DROP 不丢规则 (旧版
/// 整条丢弃: mode1 QUIC/DoH 网段/app 拦截在缺 REJECT 的
/// 内核上整段漏放)。--reject-with 参数一并去掉。
/// 返回是否改写。校验侧同口径见 reject_target。
pub fn rewrite_reject_to_drop(args: &mut Vec<String>) -> bool {
    let mut hit = false;
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == "-j" && args[i + 1] == "REJECT" {
            args[i + 1] = "DROP".to_string();
            hit = true;
            i += 2;
            if i + 1 < args.len() && args[i] == "--reject-with" {
                args.drain(i..i + 2);
            }
        } else {
            i += 1;
        }
    }
    hit
}

/// r200: 本族实际拦截 target (REJECT 支持用 REJECT,
/// 否则 DROP 改写版), 生成/校验/计数同口径。
pub fn reject_target(c: &FamilyCaps) -> &'static str {
    if c.reject { "REJECT" } else { "DROP" }
}

/// r200: 链 listing 里拦截规则条数。DROP 版排除 connmark
/// 早 DROP (非拦截规则, 不在 want 内); app/mark/端口/
/// 网段 DROP 都在 want 内。
pub fn count_reject_rules(listing: &str, c: &FamilyCaps) -> usize {
    if c.reject {
        listing.matches("REJECT").count()
    } else {
        listing
            .lines()
            .filter(|l| l.contains("-j DROP") && !l.contains("-m connmark"))
            .count()
    }
}

fn filter_unsupported_cmds(
    table: &str,
    cmds: Cmds,
    c: &FamilyCaps,
) -> (Cmds, usize, HashMap<&'static str, usize>) {
    let mut kept = Vec::with_capacity(cmds.len());
    let mut dropped = 0usize;
    let mut gaps: HashMap<&'static str, usize> = HashMap::new();
    for mut cmd in cmds {
        if cmd.len() >= 6 && cmd[3] == "-A" {
            let gap = rule_feature_gap(table, &cmd[5..], c);
            if gap == "reject" {
                // r200: 只缺 REJECT 时改写 DROP 保留规则;
                // 其它 gap (owner/mark 等) 仍丢弃降级。
                let mut args = cmd[5..].to_vec();
                rewrite_reject_to_drop(&mut args);
                cmd.truncate(5);
                cmd.extend(args);
            } else if !gap.is_empty() {
                dropped += 1;
                *gaps.entry(gap).or_insert(0) += 1;
                continue;
            }
        }
        kept.push(cmd);
    }
    (kept, dropped, gaps)
}

fn unsupported_iptables_err(out: &[u8], err: &CmdError) -> bool {
    let text = format!("{} {}", String::from_utf8_lossy(out), err.msg).to_lowercase();
    for t in [
        "xtables lock",
        "resource temporarily unavailable",
        "deadline exceeded",
        "signal: killed",
        "chain already exists",
    ] {
        if text.contains(t) {
            return false;
        }
    }
    for m in [
        "no chain/target/match",
        "couldn't load match",
        "couldn't load target",
        "couldn't find match",
        "couldn't find target",
        "could not load match",
        "could not load target",
        "invalid argument",
        "table does not exist",
        "can't initialize iptables table",
        "cannot initialize iptables table",
        "protocol not supported",
        "operation not supported",
        "function not implemented",
        "permission denied",
        "operation not permitted",
        "unknown option",
        "unrecognized option",
        "bad argument",
        "invalid option",
    ] {
        if text.contains(m) {
            return true;
        }
    }
    false
}

const PROBE_CHAIN: &str = "NORA_PROBE";

fn chain_exists(bin: &str, table: &str, chain: &str) -> bool {
    run_cmd(bin, &s(&["-w", "-t", table, "-S", chain])).is_ok()
}

fn probe_family_caps(bin: &str) -> (FamilyCaps, bool) {
    let mut caps = all_family_caps();
    let mc = if basename(bin) == "ip6tables" { "ff00::/8" } else { "224.0.0.0/4" };
    let mut definitive = true;
    // (table, [(rule, field-index)]) — field set via match below.
    // r183: connbytes/multiport 排首位。旧版排末位, vivo 慢
    // 后端撞锁 break 时永远探不到, connbytes 恒 false 无限包
    // (三份诊断 connbytes 规则数均为 0), 还缓存 inconclusive
    // 300s。先探这两项, 锁打断也先拿到旁路限包能力。
    let mangle_feats: Vec<(Vec<String>, &str)> = vec![
        (s(&["-p", "tcp", "-m", "connbytes", "--connbytes", "0:16", "--connbytes-dir", "original", "--connbytes-mode", "packets", "-j", "RETURN"]), "connbytes_mangle"),
        (s(&["-p", "tcp", "-m", "multiport", "--dports", "443,8443", "-j", "RETURN"]), "multiport"),
        (s(&["-p", "tcp", "-m", "string", "--algo", "bm", "--hex-string", "|160301|", "-j", "RETURN"]), "string_mangle"),
        (s(&["-p", "udp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"]), "nfqueue_mangle"),
        (s(&["-m", "owner", "--uid-owner", "0", "-j", "RETURN"]), "owner_mangle"),
        (s(&["-m", "mark", "--mark", "1/1", "-j", "RETURN"]), "mark_mangle"),
        (s(&["-m", "connmark", "--mark", "1/4294967295", "-j", "RETURN"]), "connmark_mangle"),
        (s(&["-p", "udp", "--dport", "53", "-j", "CONNMARK", "--set-xmark", "1/4294967295"]), "connmark_target"),
        (
            vec![
                "-j".into(),
                "MARK".into(),
                "--set-xmark".into(),
                format!("{APP_ALLOW_MARK}/{APP_MARK_MASK}"),
            ],
            "mark_target",
        ),
        (s(&["-p", "udp", "!", "-d", mc, "--dport", "5353", "-j", "RETURN"]), "neg_dst"),
    ];
    let filter_feats: Vec<(Vec<String>, &str)> = vec![
        (s(&["-p", "udp", "--dport", "443", "-m", "connbytes", "--connbytes", "0:12", "--connbytes-dir", "original", "--connbytes-mode", "packets", "-j", "RETURN"]), "connbytes_filter"),
        (s(&["-p", "udp", "--dport", "443", "-j", "NFQUEUE", "--queue-num", "2", "--queue-bypass"]), "nfqueue_filter"),
        (s(&["-m", "owner", "--uid-owner", "0", "-j", "RETURN"]), "owner_filter"),
        (s(&["-m", "mark", "--mark", "1/1", "-j", "RETURN"]), "mark_filter"),
        (s(&["-m", "connmark", "--mark", "1/4294967295", "-j", "RETURN"]), "connmark_filter"),
        (s(&["-p", "udp", "--dport", "443", "-j", "REJECT"]), "reject"),
    ];
    fn set_field(caps: &mut FamilyCaps, field: &str, v: bool) {
        match field {
            "mangle" => caps.mangle = v,
            "filter" => caps.filter = v,
            "nfqueue_mangle" => caps.nfqueue_mangle = v,
            "nfqueue_filter" => caps.nfqueue_filter = v,
            "owner_mangle" => caps.owner_mangle = v,
            "owner_filter" => caps.owner_filter = v,
            "mark_mangle" => caps.mark_mangle = v,
            "mark_filter" => caps.mark_filter = v,
            "connmark_mangle" => caps.connmark_mangle = v,
            "connmark_filter" => caps.connmark_filter = v,
            "connmark_target" => caps.connmark_target = v,
            "mark_target" => caps.mark_target = v,
            "reject" => caps.reject = v,
            "neg_dst" => caps.neg_dst = v,
            "multiport" => caps.multiport = v,
            "connbytes_mangle" => caps.connbytes_mangle = v,
            "connbytes_filter" => caps.connbytes_filter = v,
            "string_mangle" => caps.string_mangle = v,
            _ => {}
        }
    }
    for (table, feats) in [("mangle", &mangle_feats), ("filter", &filter_feats)] {
        if apply_lock_hit() { definitive = false; break; }
        let (out, res) = exec_combined(bin, &s(&["-w", "-t", table, "-N", PROBE_CHAIN]));
        if let Err(e) = &res {
            if !chain_exists(bin, table, PROBE_CHAIN) {
                // r194: 建探针链 signal 6/空 stderr = 该表被
                // 直写打坏或表本身不可用, 定性降级本守护生命
                // 周期 (definitive 缓存), 跳过该表建链/verify,
                // 不再每轮重探+逐条失败烧 36s (诊断2311)。
                if e.msg.contains("signal 6") || out.is_empty() {
                    set_field(&mut caps, table, false);
                    for (_, field) in feats {
                        set_field(&mut caps, field, false);
                    }
                    crate::logf!(
                        "{}: {} table probe aborted ({}), degrading table for this daemon lifetime — chains in {} NOT installed",
                        bin, table, e.msg, table
                    );
                } else if unsupported_iptables_err(&out, e) {
                    set_field(&mut caps, table, false);
                    for (_, field) in feats {
                        set_field(&mut caps, field, false);
                    }
                } else {
                    definitive = false;
                }
                continue;
            }
        }
        let _ = run_cmd(bin, &s(&["-w", "-t", table, "-F", PROBE_CHAIN]));
        for (rule, field) in feats {
            if apply_lock_hit() { definitive = false; break; }
            let mut args = s(&["-w", "-t", table, "-A", PROBE_CHAIN]);
            args.extend(rule.iter().cloned());
            let (out, res) = exec_combined(bin, &args);
            match res {
                Ok(()) => set_field(&mut caps, field, true),
                Err(e) if unsupported_iptables_err(&out, &e) => {
                    set_field(&mut caps, field, false);
                    // r183: 单项探针失败落日志定性 (内核缺失 vs 锁)
                    crate::logf!("{}: probe {}/{} unsupported: {}", bin, table, field,
                        String::from_utf8_lossy(&out).lines().next().unwrap_or("").trim());
                }
                Err(e) => {
                    definitive = false;
                    crate::logf!("{}: probe {}/{} inconclusive: {} {}", bin, table, field,
                        String::from_utf8_lossy(&out).lines().next().unwrap_or("").trim(), e.msg);
                }
            }
        }
        let _ = run_cmd(bin, &s(&["-w", "-t", table, "-F", PROBE_CHAIN]));
        let _ = run_cmd(bin, &s(&["-w", "-t", table, "-X", PROBE_CHAIN]));
    }
    (caps, definitive)
}

struct V6CapsState {
    caps: FamilyCaps,
    at_mono: u64,
    definitive: bool,
    set: bool,
}
// r166: v4 也要探 (multiport 不可假设); 按 bin 分开缓存, 探一次。
static CAPS_CACHE: Mutex<Option<HashMap<String, V6CapsState>>> = Mutex::new(None);

pub fn caps_for_family(bin: &str) -> FamilyCaps {
    {
        let guard = CAPS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_ref().and_then(|m| m.get(bin)) {
            // r183: inconclusive 不缓存 300s, 下轮 apply 立即重探
            // (旧版把没探到的 connbytes=false 冻 300s)。
            if st.set && st.definitive {
                return st.caps;
            }
        }
    }
    let (caps, definitive) = probe_family_caps(bin);
    // r194: 探针 signal6 已定性降级该表, 清 abort 标志免
    // 后续 mangle 建链/挂钩被误中止。
    APPLY_ABORT_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let mut guard = CAPS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        guard.get_or_insert_with(HashMap::new).insert(
            bin.to_string(),
            V6CapsState {
                caps,
                at_mono: crate::sys::mono_secs(),
                definitive,
                set: true,
            },
        );
    }
    let gaps = caps.degraded_names();
    if !gaps.is_empty() {
        crate::logf!(
            "{}: unsupported feature(s) {} — rules using them will be skipped (degraded, not counted as install failures); traffic those rules would have judged is NOT filtered",
            bin,
            gaps.join(",")
        );
    } else if !definitive {
        crate::logf!("{}: capability probe inconclusive (lock/timeout?) — unprobed connbytes/multiport treated as unsupported this round, re-probe next apply", bin);
    }
    if !caps.neg_dst {
        crate::logf!("{}: negated-dst unsupported — UDP 5353/5355 queued without negation (multicast accepted in handler, judging kept)", bin);
    }
    if caps.multiport {
        crate::logf!("{}: xt_multiport ok — port rules merged (r166)", bin);
    }
    if caps.string_mangle && !caps.connbytes_mangle {
        crate::logf!("{}: xt_string ok — all-port TCP hello prefilter (r202)", bin);
    }
    if caps.connbytes_mangle || caps.connbytes_filter {
        crate::logf!(
            "{}: xt_connbytes ok (mangle={} filter={}) — SNI/QUIC queue limited to first packets per connection (r170)",
            bin, caps.connbytes_mangle, caps.connbytes_filter
        );
    }
    caps
}

pub fn caps_for_family_cached(bin: &str) -> FamilyCaps {
    let guard = CAPS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref().and_then(|m| m.get(bin)) {
        Some(st) if st.set => st.caps,
        _ => all_family_caps(),
    }
}

fn ensure_chain(bin: &str, table: &str, chain: &str) -> bool {
    if table == "filter" && apply_abort_hit() { return false; }
    let mut last_out: Vec<u8> = Vec::new();
    let mut last_err = String::new();
    for attempt in 0..3u64 {
        if apply_lock_hit() { return false; }
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(attempt * 300));
        }
        let (out, res) = exec_combined(bin, &s(&["-w", "-t", table, "-N", chain]));
        match res {
            Ok(()) => return true,
            Err(e) => {
                last_out = out;
                last_err = e.msg;
                if apply_lock_hit() { return false; }
                if chain_exists(bin, table, chain) {
                    return true;
                }
            }
        }
    }
    crate::logf!(
        "iptables {}: cannot create chain {} in table {}: {}: {} — rules for this chain NOT installed",
        bin,
        chain,
        table,
        last_err,
        String::from_utf8_lossy(&last_out).trim()
    );
    false
}

/// r207: 整链下发降延迟/消半建窗口。诊断: apply 数百次
/// exec 逐条重建 (-F 后逐条 -A, REJ 链半建窗口内判定
/// 缺席/抖音短暂无网)、stale iptables 堆积。改:
/// 1) 优先 iptables-restore/ip6tables-restore -n (--noflush,
///    与 ipblk 灌装同口径真机已验) 单事务整链下发: -F 与
///    全部 -A 在一次 COMMIT 原子替换, 无半建窗口, 1 次
///    exec 代替数百次。--noflush 保其他链 (Box/netd/自家
///    其他链不动), :chain 声明建链, 事务内 -F 只清本链。
/// 2) 命令集哈希短路: 同 bin/table/chain 上轮成功且 cmds
///    哈希未变跳过重建 (apply 高频触发时零 exec、规则
///    计数不清零)。链被外部删/刷时 verify (队列条数/
///    REJECT 条数/hook -C) 必抓到 fail>0, apply_rules
///    第二轮 rebuild 传 force=true 绕过短路强制重建;
///    clear_rules/teardown 主动失效缓存。失败不记哈希
///    (且清旧记, 链状态未知下轮必重建)。
/// 3) restore 失败分级: 撞锁/abort/超时不逐条兜底 (只会
///    续烧抢锁, 旧链因事务未提交保持完整), 本轮 fail
///    走既有退避; 格式/规则被拒 (legacy/vivo 不兼容等)
///    记 restore-failed 哈希 (同 cmds 不再试 restore),
///    回退逐条 run_set 保旧粒度, cmds 变化后重试 restore。
type ChainKey = (String, String, String);
static CHAIN_HASH_CACHE: Mutex<Option<HashMap<ChainKey, u64>>> = Mutex::new(None);
static RESTORE_FAILED_CACHE: Mutex<Option<HashMap<ChainKey, u64>>> = Mutex::new(None);

/// FNV-1a, 参数带长度前缀防 ("ab","c")/("a","bc") 撞哈希。
fn cmds_hash(cmds: &[Cmd]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    for cmd in cmds {
        feed(&(cmd.len() as u64).to_le_bytes());
        for arg in cmd {
            feed(&(arg.len() as u64).to_le_bytes());
            feed(arg.as_bytes());
        }
    }
    h
}

fn hash_should_skip(map: &HashMap<ChainKey, u64>, key: &ChainKey, hash: u64, force: bool) -> bool {
    !force && map.get(key) == Some(&hash)
}

fn hash_record(map: &mut HashMap<ChainKey, u64>, key: ChainKey, hash: u64, success: bool) {
    if success {
        map.insert(key, hash);
    } else {
        map.remove(&key);
    }
}

fn invalidate_chain_hash(bin: &str, table: &str, chain: &str) {
    let key = (bin.to_string(), table.to_string(), chain.to_string());
    if let Ok(mut g) = CHAIN_HASH_CACHE.lock() {
        if let Some(m) = g.as_mut() {
            m.remove(&key);
        }
    }
}

/// r211: 本族链哈希快照 (r213 起 verify 跳过不再依赖,
/// 保留供诊断/后续对比)。
#[allow(dead_code)]
fn chain_hash_snapshot(bin: &str) -> HashMap<ChainKey, u64> {
    let g = CHAIN_HASH_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    g.as_ref()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.0 == bin)
                .map(|(k, v)| (k.clone(), *v))
                .collect()
        })
        .unwrap_or_default()
}

fn clear_chain_hash_caches() {
    if let Ok(mut g) = CHAIN_HASH_CACHE.lock() {
        *g = None;
    }
    if let Ok(mut g) = RESTORE_FAILED_CACHE.lock() {
        *g = None;
    }
}

/// cmds (已剥 -N) -> restore 输入。形态不合 (-F/-A 以外
/// 操作、table/chain 不符、参数含空白/引号等 restore 行
/// 格式吃不下的字符) 返回 None, 调用方回退逐条。
fn restore_input(table: &str, chain: &str, cmds: &[Cmd]) -> Option<String> {
    let name_ok = |n: &str| {
        !n.is_empty()
            && n.len() <= 28
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if !name_ok(table) || !name_ok(chain) {
        return None;
    }
    let mut out = format!("*{table}\n:{chain} - [0:0]\n");
    for cmd in cmds {
        if cmd.len() < 5 || cmd[0] != "-w" || cmd[1] != "-t" || cmd[2] != table || cmd[4] != chain {
            return None;
        }
        match cmd[3].as_str() {
            "-F" if cmd.len() == 5 => out.push_str(&format!("-F {chain}\n")),
            "-A" if cmd.len() >= 6 => {
                for arg in &cmd[5..] {
                    if arg.is_empty()
                        || arg.bytes().any(|b| {
                            b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'\\' | b'#')
                        })
                    {
                        return None;
                    }
                }
                out.push_str(&format!("-A {chain} {}\n", cmd[5..].join(" ")));
            }
            _ => return None,
        }
    }
    out.push_str("COMMIT\n");
    Some(out)
}

fn run_chain_set(bin: &str, table: &str, chain: &str, cmds: Cmds, force: bool) -> i32 {
    let rest: Cmds = if !cmds.is_empty() && cmds[0].len() >= 4 && cmds[0][3] == "-N" {
        cmds[1..].to_vec()
    } else {
        cmds
    };
    let key: ChainKey = (bin.to_string(), table.to_string(), chain.to_string());
    let hash = cmds_hash(&rest);
    {
        let g = CHAIN_HASH_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = g.as_ref() {
            if hash_should_skip(m, &key, hash, force) {
                return 0;
            }
        }
    }
    let fails = build_chain(bin, table, chain, &rest, &key, hash);
    {
        let mut g = CHAIN_HASH_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        hash_record(g.get_or_insert_with(HashMap::new), key, hash, fails == 0);
    }
    fails
}

fn build_chain(bin: &str, table: &str, chain: &str, rest: &[Cmd], key: &ChainKey, hash: u64) -> i32 {
    if apply_lock_hit() || (table == "filter" && apply_abort_hit()) {
        return 1;
    }
    let restore_bin = format!("{bin}-restore");
    let restore_failed_before = {
        let g = RESTORE_FAILED_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|m| m.get(key) == Some(&hash)).unwrap_or(false)
    };
    if !restore_failed_before {
        if let Some(input) = restore_input(table, chain, rest) {
            if crate::util::look_path(&restore_bin).is_some() {
                let t0 = std::time::Instant::now();
                let (out, res) = exec_cmd_stdin(
                    &restore_bin,
                    &s(&["-w", "5", "-n"]),
                    2,
                    Some(input.as_bytes()),
                );
                match res {
                    Ok(()) => {
                        crate::logf!(
                            "iptables {}: {}/{} rebuilt via restore ({} cmds, {}ms, r207)",
                            bin, table, chain, rest.len(), t0.elapsed().as_millis()
                        );
                        return 0;
                    }
                    Err(e) => {
                        let out_s = String::from_utf8_lossy(&out);
                        // 撞锁/abort/超时: 事务未提交旧链完整,
                        // 不逐条兜底续烧, 本轮失败走退避重试。
                        if apply_lock_hit()
                            || apply_abort_hit()
                            || out_s.contains("xtables lock")
                            || e.msg.starts_with("signal")
                        {
                            crate::logf!(
                                "iptables {}: restore {}/{} aborted ({}): {} — old chain kept, no per-rule fallback this round",
                                bin, table, chain, e.msg, out_s.trim()
                            );
                            return 1;
                        }
                        crate::logf!(
                            "iptables {}: restore {}/{} failed ({}): {} — falling back to per-rule install",
                            bin, table, chain, e.msg, out_s.trim()
                        );
                        let mut g = RESTORE_FAILED_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                        g.get_or_insert_with(HashMap::new).insert(key.clone(), hash);
                    }
                }
            }
        }
    }
    if !ensure_chain(bin, table, chain) {
        return 1;
    }
    run_set(bin, rest, false)
}

fn ensure_hook(bin: &str, table: &str, chain: &str, check: &Cmd, insert: &Cmd) -> bool {
    if apply_lock_hit() { return false; }
    if table == "filter" && apply_abort_hit() { return false; }
    if run_cmd(bin, check).is_ok() {
        return true;
    }
    let mut last_out: Vec<u8> = Vec::new();
    let mut last_err = String::new();
    for attempt in 0..3u64 {
        if apply_lock_hit() { return false; }
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(attempt * 300));
        }
        let (out, res) = exec_combined(bin, insert);
        match res {
            Ok(()) => return true,
            Err(e) => {
                last_out = out;
                last_err = e.msg;
                if apply_lock_hit() { return false; }
                if !chain_exists(bin, table, chain) {
                    crate::logf!(
                        "iptables {}: chain {} in table {} vanished before its jump was inserted ({}: {}) — family rebuild required",
                        bin,
                        chain,
                        table,
                        last_err,
                        String::from_utf8_lossy(&last_out).trim()
                    );
                    return false;
                }
                if run_cmd(bin, check).is_ok() {
                    return true;
                }
            }
        }
    }
    crate::logf!(
        "iptables {}: cannot insert jump to {} in table {}: {}: {} — chain built but NOT hooked",
        bin,
        chain,
        table,
        last_err,
        String::from_utf8_lossy(&last_out).trim()
    );
    false
}

/// r154 链序强制（先过滤后代理）：本模块 OUTPUT 跳转必须排在 Box
/// 代理跳转之前。Box 后启动常把自己的链插到 OUTPUT 第 1 位，把
/// 本模块挤到后面——包先被打 proxy mark，本模块链内 mark RETURN
/// 直接放行，DNS/SNI 被代理吞（TPROXY 下 DNS 还会被 PREROUTING
/// 劫走）。发现违规就删本模块跳转并插回代理跳转之前（自家 net
/// bypass MARK 在前的位置不动）。无代理跳转时不做任何事。
fn ensure_hook_order(bin: &str, table: &str, chain: &str, proxy_marks: &[u32]) {
    if apply_lock_hit() { return; }
    let (out, res) = exec_output(bin, &s(&["-w", "-t", table, "-S", "OUTPUT"]));
    if res.is_err() {
        return;
    }
    let listing = String::from_utf8_lossy(&out);
    let Some(pos) = crate::boxproxy::output_order_insert_pos(&listing, &[chain], proxy_marks)
    else {
        return;
    };
    // 本模块跳转已在位但排在代理之后才需要搬；缺失由 ensure_hook 补
    // （它插第 1 位，天然在代理之前），这里只处理已在位违规。
    let hooked = listing.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 2 && f[0] == "-A" && f[1] == "OUTPUT"
            && f.windows(2).any(|w| w[0] == "-j" && w[1] == chain)
    });
    if !hooked {
        return;
    }
    // r215 诊断1550: 先插后删。旧版先删后插, 两条 exec 之间
    // OUTPUT 无我方跳转; 先插新跳转 (短暂重复无害, 包先命中
    // 我方链) 再删旧跳转, 全程不断判定。delete_jump_loop 只删
    // 一条? 它循环删全部同形态, 会把新插的也删掉——故这里只
    // 删一条旧跳转 (重复跳转由下轮 ensure 收敛)。
    let pos_s = pos.to_string();
    match exec_combined(bin, &s(&["-w", "-t", table, "-I", "OUTPUT", &pos_s, "-j", chain])) {
        (_, Ok(())) => {
            // 删一条旧跳转 (新跳转在 pos, 旧跳转在其后; -D 删
            // 第一条匹配会误删新跳转, 故按行号删最后一条匹配)。
            if let (out2, Ok(())) = exec_output(bin, &s(&["-w", "-t", table, "-S", "OUTPUT"])) {
                let listing2 = String::from_utf8_lossy(&out2);
                let mut last: Option<usize> = None;
                let mut n = 0usize;
                for l in listing2.lines() {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.len() >= 2 && f[0] == "-A" && f[1] == "OUTPUT" {
                        n += 1;
                        if f.windows(2).any(|w| w[0] == "-j" && w[1] == chain) {
                            last = Some(n);
                        }
                    }
                }
                if let Some(ln) = last {
                    if ln != pos {
                        let _ = run_cmd(bin, &s(&["-w", "-t", table, "-D", "OUTPUT", &ln.to_string()]));
                    }
                }
            }
            crate::logf!(
                "iptables {}: {} OUTPUT jump was behind Box proxy jump — moved before it (filter-before-proxy, pos {}, r215 insert-first)",
                bin, chain, pos
            )
        }
        (out, Err(e)) => {
            // 搬失败绝不留无跳转状态：插回第 1 位兜底
            let _ = run_cmd(bin, &s(&["-w", "-t", table, "-I", "OUTPUT", "1", "-j", chain]));
            crate::logf!(
                "iptables {}: cannot move {} jump before Box proxy jump ({}): {} — re-inserted at OUTPUT 1",
                bin, chain, e.msg, String::from_utf8_lossy(&out).trim()
            );
        }
    }
}

/// r213: 只修 OUTPUT 链序 (搬本模块跳转到 Box 代理跳转
/// 之前), 不整链重挂。开机宽限装链后 Box 核心起来把自己
/// 插到 OUTPUT 第 1 位时用; 整链 apply 7s 级 churn 会打断
/// 首开应用长连接 (诊断1520 抖音第一次搜索)。
pub fn heal_hook_order(cfg: &Config) {
    APPLY_LOCK_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
    for bin in iptables_bins() {
        let caps = caps_for_family_cached(&bin);
        if caps.mangle {
            ensure_hook_order(&bin, "mangle", CHAIN_NAME, &cfg.proxy_marks);
        }
        if caps.filter {
            ensure_hook_order(&bin, "filter", REJECT_CHAIN_NAME, &cfg.proxy_marks);
        }
    }
}

/// r217 诊断1725: grace marking off 后链尾残留。尾规则按
/// cfg.boot_grace 在 apply 时生成 (rules.rs), 模式认出只关
/// BOOT_GRACE_ACTIVE + 搬链序不重挂链, 尾规则仍把每个新
/// SNI 放行连接打 CONN_MARK_GRACE (覆盖 verdict_decided
/// ctnetlink 已写的 ALLOW), 链头 guard 清 Box proxy mark
/// 直连跳过代理, 直到下一次 apply 才换回——新连接长期绕
/// Box, 与 r216「新连接走代理」相悖。同类检查: QUIC 走
/// verdict_quic ctnetlink/verdict connmark 直写、filter 链
/// 无 CONNMARK 尾, DNS plain verdict 不打标, 两者关标志
/// 即生效无链上残留; mangle/filter 的 grace guard 只是
/// match 恒装, 存量直连靠它活到自然关闭, 不动。链上唯一
/// grace 写者就是这条尾规则。
/// 从 -S listing 定位 grace 尾规则的规则号 (1 起, 只数
/// 本链 -A 行)。认法: -m mark 判定 bit + -j CONNMARK
/// --set-xmark grace/全掩码, 十进制/十六进制 dump 互认;
/// guard 的 -m connmark --mark grace -j ACCEPT/MARK 不中。
pub fn grace_tail_rule_positions(listing: &str) -> Vec<usize> {
    grace_tail_rules(listing).into_iter().map(|(pos, _)| pos).collect()
}

/// r218: grace 尾规则全集 = 判定 bit 尾 + connbytes 耗尽补
/// 打标尾 (tcp 25:/udp 17:)。返回 (规则号, -R 替换参数):
/// 替换版只把 connmark 值换 ALLOW, 其余形态原样保留
/// (proto/端口排除/connbytes 范围从 listing 解析, 十进制/
/// 十六进制 dump 互认); guard (-m connmark grace ACCEPT)
/// 与 ALLOW 尾不误认。
pub fn grace_tail_rules(listing: &str) -> Vec<(usize, Vec<String>)> {
    let dec = format!("{DECISION_ALLOW_MARK}/{DECISION_ALLOW_MARK}");
    let dec_hex = format!("{DECISION_ALLOW_MARK:#x}/{DECISION_ALLOW_MARK:#x}");
    let grace = format!("{CONN_MARK_GRACE}/4294967295");
    let grace_hex = format!("{CONN_MARK_GRACE:#x}/0xffffffff");
    let mut out = Vec::new();
    let mut n = 0usize;
    for line in listing.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 2 || toks[0] != "-A" || toks[1] != CHAIN_NAME {
            continue;
        }
        n += 1;
        let pair = |a: &str, vals: &[&str]| {
            toks.windows(2).any(|w| w[0] == a && vals.contains(&w[1]))
        };
        let val = |a: &str| {
            toks.windows(2).find(|w| w[0] == a).map(|w| w[1].to_string())
        };
        if !pair("-j", &["CONNMARK"]) || !pair("--set-xmark", &[grace.as_str(), grace_hex.as_str()]) {
            continue;
        }
        if pair("-m", &["mark"]) && pair("--mark", &[dec.as_str(), dec_hex.as_str()]) {
            out.push((n, grace_tail_replace_args()));
        } else if pair("-m", &["connbytes"]) {
            // -p tcp -m multiport ! --dports 53,.. -m connbytes
            // --connbytes 25: --connbytes-dir original
            // --connbytes-mode packets -j CONNMARK --set-xmark ..
            let mut args: Vec<String> = Vec::new();
            if let Some(proto) = val("-p") {
                args.extend(["-p".into(), proto]);
            }
            if pair("-m", &["multiport"]) {
                if let Some(ports) = val("--dports") {
                    args.extend(["-m".into(), "multiport".into(), "!".into(),
                                 "--dports".into(), ports]);
                }
            } else if let Some(port) = val("--dport") {
                args.extend(["!".into(), "--dport".into(), port]);
            }
            args.extend([
                "-m".into(), "connbytes".into(), "--connbytes".into(),
                val("--connbytes").unwrap_or_else(|| "25:".into()),
                "--connbytes-dir".into(),
                val("--connbytes-dir").unwrap_or_else(|| "original".into()),
                "--connbytes-mode".into(),
                val("--connbytes-mode").unwrap_or_else(|| "packets".into()),
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                format!("{CONN_MARK_ALLOW}/4294967295"),
            ]);
            out.push((n, args));
        }
    }
    out
}

fn grace_tail_replace_args() -> Vec<String> {
    vec![
        "-m".into(), "mark".into(), "--mark".into(),
        format!("{DECISION_ALLOW_MARK}/{DECISION_ALLOW_MARK}"),
        "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
        format!("{CONN_MARK_ALLOW}/4294967295"),
    ]
}

/// r217: grace 尾规则原地替换命令 (-R 同号换 ALLOW 版,
/// 不整链重挂、不打断存量; 与 rules.rs 非 grace 尾同形态)。
pub fn grace_tail_replace_cmd(rulenum: usize) -> Cmd {
    let mut cmd = vec![
        "-w".into(), "-t".into(), "mangle".into(), "-R".into(),
        CHAIN_NAME.into(), rulenum.to_string(),
    ];
    cmd.extend(grace_tail_replace_args());
    cmd
}

/// r217: grace marking off 时把 v4+v6 链尾 grace 尾规则
/// -R 原地换回 CONN_MARK_ALLOW。返回 true = 两族都已无
/// grace 尾 (换好/本来就是 ALLOW/无尾规则如 SNI 关或
/// caps 丢弃); false = 有一族没换成, 调用方 fallback
/// 整链 apply (boot_grace 已关, apply 生成 ALLOW 尾)。
/// 存量 grace 连接 connmark 不动, guard 保直连到自然关闭。
pub fn swap_grace_tail_to_allow() -> bool {
    let mut ok = true;
    for bin in iptables_bins() {
        let caps = caps_for_family_cached(&bin);
        if !caps.mangle {
            continue;
        }
        let (out, res) = exec_combined(&bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME]));
        if let Err(e) = res {
            crate::logf!(
                "iptables {}: grace tail swap cannot list mangle/{} ({}): {} — fallback apply needed (r217)",
                bin, CHAIN_NAME, e.msg, String::from_utf8_lossy(&out).trim()
            );
            ok = false;
            continue;
        }
        let listing = String::from_utf8_lossy(&out).into_owned();
        let tail_rules = grace_tail_rules(&listing);
        let positions: Vec<usize> = tail_rules.iter().map(|(pos, _)| *pos).collect();
        if positions.is_empty() {
            crate::logf!(
                "iptables {}: grace tail already ALLOW/absent in mangle/{} (r217)",
                bin, CHAIN_NAME
            );
            continue;
        }
        let mut swapped = true;
        for (pos, args) in &tail_rules {
            let mut cmd = vec![
                "-w".to_string(), "-t".into(), "mangle".into(), "-R".into(),
                CHAIN_NAME.into(), pos.to_string(),
            ];
            cmd.extend(args.iter().cloned());
            let (out, res) = exec_combined(&bin, &cmd);
            if let Err(e) = res {
                crate::logf!(
                    "iptables {}: grace tail -R {} failed ({}): {} — fallback apply needed (r217)",
                    bin, pos, e.msg, String::from_utf8_lossy(&out).trim()
                );
                swapped = false;
                ok = false;
            }
        }
        if !swapped {
            continue;
        }
        // 复读确认无 grace 尾残留 (-R 成功但链被并发改过时兜底)
        let (out, res) = exec_combined(&bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME]));
        let still = res.is_ok()
            && !grace_tail_rule_positions(&String::from_utf8_lossy(&out)).is_empty();
        if still || res.is_err() {
            crate::logf!(
                "iptables {}: grace tail still present after -R in mangle/{} — fallback apply needed (r217)",
                bin, CHAIN_NAME
            );
            ok = false;
            continue;
        }
        // 链已不是哈希缓存里那套 grace cmds, 失效缓存免下轮
        // apply 误判同集跳过 (下轮生成 ALLOW 集哈希本就不同,
        // 这里是口径诚实)。
        invalidate_chain_hash(&bin, "mangle", CHAIN_NAME);
        crate::logf!(
            "iptables {}: grace tail swapped to ALLOW in place (-R {:?}, no chain rebuild, r217)",
            bin, positions
        );
    }
    ok
}

pub fn write_rules_state(fail: i32, reason: &str) {
    let (ok, reason) = if fail == 0 { (1, "") } else { (0, reason) };
    let body = format!("ok={ok}\nfailed={fail}\nreason={reason}\nat={}\n", crate::sys::now_unix());
    let _ = crate::util::write_file_atomic(&crate::paths::data_dir().join("run/rules.env"), body.as_bytes());
}

/// r173: rules.env ok=0 自愈（装包/开机 apply 瞬时失败留下的
/// install_failed，链其实已建好）。REJ 链 v4/v6 各 >=4 条就清掉。
/// 旧版只在 self-check 里做且在判定之后，首页横幅（panel status）
/// 永远先报「规则未就绪 install_failed」误导去更新云端（实拍：
/// 拦截 41.1% 在工作、云端刚更新成功仍报）。现抽共享：panel
/// status 与 self-check 判定前都调；60s 节流防真失败时每次面板
/// 轮询都跑两条 iptables（中低端卡顿）。返回当前是否 ok。
pub fn heal_rules_env(data: &std::path::Path) -> bool {
    let env_path = data.join("run/rules.env");
    let text = std::fs::read_to_string(&env_path).unwrap_or_default();
    let kv = |k: &str| -> String {
        text.lines()
            .filter_map(|l| l.split_once('='))
            .find(|(key, _)| key.trim() == k)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    match kv("ok").as_str() {
        "1" => return true,
        "0" => {}
        _ => return false,
    }
    // r175: apply 进行中不自愈翻 ok=1 (竞态+面板轮询抢锁)
    if kv("reason") == "applying" {
        return false;
    }
    let throttle = data.join("run/.rules_heal_at");
    if let Ok(m) = std::fs::metadata(&throttle) {
        if let Ok(mt) = m.modified() {
            if mt.elapsed().map(|e| e.as_secs() < 60).unwrap_or(false) {
                return false;
            }
        }
    }
    let _ = std::fs::write(&throttle, b"");
    let count_rej = |b: &str| -> i64 {
        let (out, _) = exec_output(b, &s(&["-w", "5", "-S", "NORA_ADBLOCK_REJ"]));
        String::from_utf8_lossy(&out)
            .lines()
            .filter(|l| l.contains("-A "))
            .count() as i64
    };
    let bins = iptables_bins();
    let n4 = count_rej("iptables");
    let n6 = if bins.iter().any(|b| b == "ip6tables") {
        count_rej("ip6tables")
    } else {
        4 // 无 ip6tables 的机器不卡 v6 面
    };
    if n4 >= 4 && n6 >= 4 {
        let body = format!(
            "ok=1\nfailed=0\nreason=selfhealed\nat={}\n",
            crate::sys::now_unix()
        );
        let _ = crate::util::write_file_atomic(&env_path, body.as_bytes());
        crate::logf!(
            "rules.env self-healed: REJ v4={n4} v6={n6}, cleared stale ok=0 (install_failed)"
        );
        return true;
    }
    false
}

pub fn write_rules_meta(cfg: &Config, pid: i32, failed: i32) {
    let dot_rule = if cfg.dot_filter { "independent" } else { "off" };
    let gaps = caps_for_family_cached("ip6tables").degraded_names();
    let v6_degraded = if gaps.is_empty() { "none".to_string() } else { gaps.join(",") };
    let body = format!(
        "version={}\npid={}\nsni_filter={}\ndot_filter={}\ndoh_filter={}\ndot_rule={}\ndot_port=853\nrules_failed={}\nv6_degraded={}\nat={}\n",
        crate::paths::DAEMON_VERSION,
        pid,
        crate::util::bool_int(cfg.sni_filter),
        crate::util::bool_int(cfg.dot_filter),
        crate::util::bool_int(cfg.doh_filter),
        dot_rule,
        failed,
        v6_degraded,
        crate::sys::now_unix()
    );
    let _ = crate::util::write_file_atomic(&crate::paths::data_dir().join("run/rules.meta"), body.as_bytes());
}

/// r179: iptables 风暴清理。r178 只杀 ppid=1 孤儿, 真机刷后
/// pidof 仍数千: 软重启不清旧进程, 孤儿被 ksud/init 子收割者
/// 接管 ppid!=1, 僵尸 cmdline 为空也漏。现按 cmdline 认自家
/// (NORA_) 且存活>30s 的 iptables 系一律杀 (正常命令 -w5
/// 最多活 ~12s, >30s 必是等锁堆积; netd/Box 命令无 NORA_
/// 不受影响); 自家僵尸 waitpid 回收。风暴门槛 >20 才动手,
/// 永久root正常形态不触发。
/// r220 智能清理自家无用进程: 纯判据 (可测)。
/// 只认三类自家形态, 其余一律 None (Box/netd/系统进程永不误杀):
/// 1) iptables 系 cmdline 带 NORA_ / 父进程自家 / 孤儿带 -w;
/// 2) restore 同上, 孤儿 15s 即清 (父死无人喂 stdin 必挂锁);
/// 3) 自家二进制残留: 长驻型 exe 已删+非 pidfile 守护+龄>120s
///    (旧版守护/看护), 一次性子命令孤儿+龄>300s。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcResidue {
    IptablesStorm,
    IptablesStuck,
    Restore,
    OldDaemon,
    OneShot,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_proc_residue(
    comm: &str,
    argv: &[String],
    cmdline: &str,
    exe: &str,
    ppid: i32,
    age_s: f64,
    parent_ours: bool,
    is_daemon_pid: bool,
) -> Option<ProcResidue> {
    // 明确永不碰: Box 核心/系统进程 (判据本就不命中, 双保险)。
    if matches!(
        comm,
        "netd" | "init" | "ksud" | "system_server" | "mihomo" | "boxproxy" | "zygote" | "zygote64"
    ) || exe.contains("com.boxproxy.box")
        || exe.contains("/system/")
    {
        return None;
    }
    let argv0_base = argv.first().map(|a| basename(a)).unwrap_or_default();
    let own_ipt = cmdline.contains("NORA_") || parent_ours;
    if matches!(argv0_base, "iptables-restore" | "ip6tables-restore") {
        if (ppid <= 1 && cmdline.contains("NORA_") && age_s > 15.0)
            || (age_s > 100.0 && (own_ipt || ppid <= 1))
        {
            return Some(ProcResidue::Restore);
        }
        return None;
    }
    if matches!(argv0_base, "iptables" | "ip6tables") {
        if age_s > 30.0 && (own_ipt || (ppid <= 1 && cmdline.contains(" -w"))) {
            return Some(ProcResidue::IptablesStuck);
        }
        if age_s > 8.0 && (own_ipt || (ppid == 1 && cmdline.contains(" -w"))) {
            return Some(ProcResidue::IptablesStorm);
        }
        return None;
    }
    // 自家二进制残留: exe 必须在模块目录且名 nora-adblockd*。
    let exe_clean = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let exe_deleted = exe.ends_with("(deleted)");
    if !(exe_clean.contains("nora_adblock") && basename(exe_clean).starts_with("nora-adblockd")) {
        return None;
    }
    if is_daemon_pid {
        return None;
    }
    let sub = argv.get(1).map(|s| s.as_str()).unwrap_or("--start");
    const LONG_RUNNING: &[&str] = &[
        "--start", "watchdog", "cloud-watchdog", "daemon-shield",
        "daemon-shield-later", "daemon-run", "ipblk-guard", "iprev-guard",
        "emulated-soft-reboot",
    ];
    if LONG_RUNNING.contains(&sub) {
        // 当前版长驻进程 exe 不删; 删了必是升级后旧版残留。
        // SIGKILL 不给旧守护 clear_rules 机会 (会清新链)。
        if exe_deleted && age_s > 120.0 {
            return Some(ProcResidue::OldDaemon);
        }
        return None;
    }
    // 一次性子命令: 孤儿且超龄必是挂死残留 (父活着的不碰,
    // 面板/看护可能还在等它)。
    if ppid <= 1 && age_s > 300.0 {
        return Some(ProcResidue::OneShot);
    }
    None
}

pub fn reap_orphan_iptables() -> usize {
    // 自家僵尸子进程回收 (kill 对僵尸无效)
    let mut zombies = 0usize;
    loop {
        let mut st: i32 = 0;
        let r = unsafe { crate::sys::waitpid(-1, &mut st, crate::sys::WNOHANG) };
        if r > 0 { zombies += 1; } else { break; }
        if zombies > 100000 { break; }
    }
    let uptime: f64 = std::fs::read_to_string("/proc/uptime").ok()
        .and_then(|t| t.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0.0);
    // r180: 门槛 20->8、龄 30s->8s。r179 真机仍 283 个:
    // 堆积在 30s 龄内就成形, 清理永远慢一拍。gate 上限 2 后
    // 正常自家 iptables 恒 <=2, >8 个龄>8s 的 NORA_ 命令必是
    // 旧版/绕门控残留等锁堆积; restore 合法最长 90s 超时,
    // 龄>100s 必是孤儿持锁, 单个也杀。先读 comm 过滤再读
    // stat/cmdline, 15s 一轮扫描不烧 CPU。
    // r220: 扫描面扩到自家二进制残留; comm 先过滤 (iptables 系
    // + nora-*), 其余进程不读 cmdline/exe, 60s 一轮不烧 CPU。
    let self_pid = std::process::id() as i32;
    let self_ppid = proc_ppid(self_pid);
    let daemon_pid: i32 = std::fs::read_to_string(crate::paths::data_dir().join("run/daemon.pid"))
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0);
    let mut storm: Vec<i32> = Vec::new();
    let mut stuck: Vec<(i32, ProcResidue)> = Vec::new();
    let mut zombies_seen = 0usize;
    let Ok(rd) = std::fs::read_dir("/proc") else { return zombies };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<i32>() else { continue };
        if pid == self_pid || pid == self_ppid {
            continue;
        }
        let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
        let comm = comm.trim();
        let ipt_comm = matches!(
            comm,
            "iptables" | "ip6tables" | "iptables-restor" | "ip6tables-resto"
                | "iptables-restore" | "ip6tables-restore"
        );
        if !ipt_comm && !comm.starts_with("nora-") {
            continue;
        }
        let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
        let Some(rest) = stat.rsplit_once(')').map(|x| x.1) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 20 { continue; }
        // 僵尸 kill 无效: 自家子进程已 waitpid 回收; 他人僵尸只
        // 计数进诊断 (父进程是旧守护残留时清父后由 init 收割)。
        if f[0] == "Z" {
            zombies_seen += 1;
            continue;
        }
        let start: f64 = f[19].parse::<f64>().unwrap_or(0.0) / 100.0;
        let age = if uptime > 0.0 { uptime - start } else { 0.0 };
        let argv = proc_argv(pid);
        let cmd = argv.join(" ");
        let ppid: i32 = f[1].parse().unwrap_or(0);
        let parent_ours = ppid > 1 && {
            let pargv = proc_argv(ppid);
            pargv.first().map(|a| a.contains("nora_adblock") && basename(a).starts_with("nora-adblockd")).unwrap_or(false)
        };
        let exe = std::fs::read_link(e.path().join("exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        match classify_proc_residue(
            comm, &argv, &cmd, &exe, ppid, age, parent_ours, pid == daemon_pid,
        ) {
            Some(ProcResidue::IptablesStorm) => storm.push(pid),
            Some(kind) => {
                crate::logf!(
                    "proc cleanup r220: kill {kind:?} pid={pid} age={age:.0}s ppid={ppid} cmd={}",
                    cmd.trim()
                );
                stuck.push((pid, kind));
            }
            None => {}
        }
    }
    let (mut n_ipt, mut n_restore, mut n_old, mut n_oneshot) = (0usize, 0usize, 0usize, 0usize);
    // 风暴门槛保留: 龄 8-30s 的自家 iptables 超 8 个才成批清;
    // 龄>30s 单个必挂 (正常命令 -w5 最多 ~12s) 直接清。
    if storm.len() > 8 {
        n_ipt += storm.len();
        for pid in storm {
            unsafe { crate::sys::kill(pid, crate::sys::SIGKILL) };
        }
    }
    for (pid, kind) in stuck {
        match kind {
            ProcResidue::IptablesStuck => n_ipt += 1,
            ProcResidue::Restore => n_restore += 1,
            ProcResidue::OldDaemon => n_old += 1,
            ProcResidue::OneShot => n_oneshot += 1,
            ProcResidue::IptablesStorm => {}
        }
        unsafe { crate::sys::kill(pid, crate::sys::SIGKILL) };
    }
    let killed = n_ipt + n_restore + n_old + n_oneshot;
    if killed > 0 || zombies > 0 {
        crate::logf!(
            "proc cleanup r220: zombies={zombies} iptables={n_ipt} restore={n_restore} old_daemon={n_old} oneshot={n_oneshot} zombies_seen={zombies_seen}"
        );
    }
    // 诊断可见: 落 proc_cleanup.state (有清理才写, 或文件缺失/
    // 超 1h 补写一轮零值, 防 apply 路径频繁写盘)。
    let state_path = crate::paths::data_dir().join("run/proc_cleanup.state");
    let stale_state = std::fs::metadata(&state_path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() > 3600)
        .unwrap_or(true);
    if killed > 0 || zombies > 0 || stale_state {
        let body = format!(
            "at={}\nzombies={zombies}\niptables={n_ipt}\nrestore={n_restore}\nold_daemon={n_old}\noneshot={n_oneshot}\nzombies_seen={zombies_seen}\ntotal={}\n",
            crate::sys::now_unix(),
            killed + zombies
        );
        let _ = crate::util::write_file_atomic(&state_path, body.as_bytes());
    }
    killed + zombies
}

pub fn apply_rules(cfg: &Config, uids: &[i32], box_present: bool) {
    // r207: apply 总耗时一行 (含 reap/单飞等待/caps/verify,
    // 诊断对照逐条重建时代的数百次 exec)。
    let apply_t0 = std::time::Instant::now();
    let _guard = APPLY_MU.lock().unwrap_or_else(|e| e.into_inner());
    reap_orphan_iptables();
    // r180 跨进程单飞: 另一进程正在 apply/clear 时等 20s,
    // 仍忙中止本轮 (对方收尾后自愈退避再来), 不双份逐条抢锁。
    let Some(_flight) = apply_single_flight() else {
        // 对方在 apply 不是 xtables 锁故障, 不触发 300s 退避,
        // 链检 60s 后确认对方成果即可。
        APPLY_LOCK_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
        crate::logf!("iptables apply skipped: another process is applying (single-flight, {}ms)", apply_t0.elapsed().as_millis());
        return;
    };
    APPLY_LOCK_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
    APPLY_ABORT_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
    APPLY_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
    // r173: apply 开始先落 applying, 面板不再读到上一轮旧账
    // (install_failed) 或缺失 (rules_env_missing) 误报; 成功/
    // 失败收尾都会覆盖。诊断1654 apply 撞锁数分钟 rules.env
    // 一直缺失就是这个形态。
    write_rules_state(1, "applying");
    let bins = iptables_bins();
    if bins.is_empty() {
        crate::logf!("error: no iptables/ip6tables binary found — filtering is NOT active");
        write_rules_state(1, "missing_iptables");
        write_rules_meta(cfg, crate::sys::getpid_safe(), 1);
        crate::logf!("iptables apply done: fail=1 elapsed={}ms (r207)", apply_t0.elapsed().as_millis());
        APPLY_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
        return;
    }
    // r194: filter 表 abort 自愈。r193 xkernel 直写后 vivo
    // filter 表 iptables 恒 signal 6, REJ 建不了、IP applied=0,
    // 且完整重启会丢临时 root 不能靠重启。apply 前先测 filter
    // 可读, abort 就用 xdirect raw 摘自家 KDX 链段 (不依赖
    // iptables 二进制) 恢复可读再建链; 摘完仍 abort 则 caps
    // 探针定性降级 filter, mangle 判定照常, 不烧 maint。
    for bin in &bins {
        let fam = if basename(bin) == "ip6tables" { 6 } else { 4 };
        let (out, res) = exec_output(bin, &s(&["-w", "-t", "filter", "-S", "OUTPUT"]));
        if let Err(e) = &res {
            if e.msg.contains("signal 6") || out.is_empty() {
                crate::logf!(
                    "iptables {}: filter table unreadable ({}) — clearing own xkernel chains via raw replace to recover",
                    bin, e.msg
                );
                match crate::xdirect::clear_force(fam) {
                    Ok(()) => {
                        let (_, res2) = exec_output(bin, &s(&["-w", "-t", "filter", "-S", "OUTPUT"]));
                        crate::logf!(
                            "iptables {}: filter recovery clear_force done, readable={}",
                            bin, res2.is_ok()
                        );
                    }
                    Err(e2) => crate::logf!(
                        "iptables {}: filter recovery clear_force failed: {}",
                        bin, e2
                    ),
                }
            }
        }
    }
    APPLY_ABORT_HIT.store(false, std::sync::atomic::Ordering::SeqCst);
    let mut cfg = cfg.clone();
    let mut total_fail = 0i32;
    let mut reason = "";
    if cfg.quic_mode == 2 && !nfqueue_available() {
        crate::logf!("QUIC_MODE=2 but nfnetlink_queue is unavailable — degrading to mode 1 (REJECT): UDP/443 is blocked wholesale, per-SNI judgement is NOT active");
        cfg.quic_mode = 1;
        total_fail += 1;
        reason = "quic_nfqueue_unavailable";
    }
    if bins.len() < 2 {
        let mut missing = "ip6tables";
        for want in ["iptables", "ip6tables"] {
            if !bins.iter().any(|b| b == want) {
                missing = want;
            }
        }
        crate::logf!(
            "warning: only {} iptables binary found — {} is NOT filtered",
            go_list_str(&bins),
            missing
        );
        total_fail += 1;
        // reason strings are &'static via match
        reason = if missing == "iptables" { "missing_iptables" } else { "missing_ip6tables" };
    }
    let app = crate::apprules::load_app_rule_entries(&crate::paths::data_dir());
    for bin in &bins {
        let mut fail = apply_family(bin, &cfg, uids, box_present, &app, false);
        if fail > 0 && (apply_lock_hit() || apply_abort_hit()) {
            // r175/r194: 撞锁/filter abort 不整族重建 (只会再烧)
            crate::logf!(
                "iptables {}: xtables lock busy — aborting apply round, will retry after backoff",
                bin
            );
        } else if fail > 0 {
            crate::logf!(
                "iptables {}: {} rule check(s) failed after apply — rebuilding chains once",
                bin,
                fail
            );
            // r207: rebuild 轮 force=true 绕过命令集哈希短路
            // (verify 已证明链与期望不符, 同 cmds 也必须重建)。
            fail = apply_family(bin, &cfg, uids, box_present, &app, true);
        }
        total_fail += fail;
        if apply_lock_hit() { break; } // r177 跨族不续烧
    }
    if total_fail > 0 && apply_abort_hit() {
        reason = "filter_abort";
    } else if total_fail > 0 && apply_lock_hit() {
        reason = "xtables_lock";
    } else if total_fail > 0 && reason.is_empty() {
        reason = "install_failed";
    }
    write_rules_state(total_fail, reason);
    write_rules_meta(&cfg, crate::sys::getpid_safe(), total_fail);
    crate::logf!(
        "iptables apply done: fail={} reason={} elapsed={}ms (r207)",
        total_fail,
        if reason.is_empty() { "ok" } else { reason },
        apply_t0.elapsed().as_millis()
    );
    APPLY_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
}

fn apply_family(bin: &str, cfg: &Config, uids: &[i32], box_present: bool, app: &[AppRuleEntry], force: bool) -> i32 {
    let v6 = basename(bin) == "ip6tables";
    let caps = caps_for_family(bin);
    let mut fail = 0i32;
    let build = |table: &str, chain: &str, cmds: Cmds| -> i32 {
        if !caps.table_ok(table) {
            invalidate_chain_hash(bin, table, chain);
            crate::logf!(
                "iptables {}: {} table unsupported — skipping chain {} (IPv6 degraded, not an install failure)",
                bin, table, chain
            );
            return 0;
        }
        let (kept, dropped, gaps) = filter_unsupported_cmds(table, cmds, &caps);
        if dropped > 0 {
            let mut parts: Vec<String> = gaps.iter().map(|(g, n)| format!("{g}×{n}")).collect();
            parts.sort();
            crate::logf!(
                "iptables {}: skipping {} rule(s) in {}/{} using unsupported feature(s) {} — IPv6 degraded, not an install failure",
                bin, dropped, table, chain, parts.join(",")
            );
        }
        run_chain_set(bin, table, chain, kept, force)
    };
    let captive_ips = crate::rules::load_captive_ips(&crate::paths::data_dir());
    fail += build("mangle", CHAIN_NAME, crate::rules::setup_commands_app_mp_captive_x(cfg, uids, box_present, v6, app, caps.multiport, caps.connbytes_mangle, &captive_ips, caps.neg_dst, caps.string_mangle));
    if apply_lock_hit() {
        return fail.max(1);
    }
    // r87: hook each chain as soon as it is built. The old order
    // built mangle + reject (hundreds of DoH-CIDR rules) + inbound
    // first and hooked last; on vivo each iptables exec is slow, so
    // for tens of seconds the chain existed fully built but OUTPUT
    // had no jump and nothing was filtered (diag 22:57), with the
    // status still claiming rules_ok from the previous apply.
    if caps.mangle && !ensure_hook(bin, "mangle", CHAIN_NAME, &hook_check_command(), &hook_command()) {
        fail += 1;
    }
    if caps.mangle {
        ensure_hook_order(bin, "mangle", CHAIN_NAME, &cfg.proxy_marks);
    }
    if apply_lock_hit() {
        return fail.max(1);
    }
    if need_reject_app(cfg, app) {
        fail += build("filter", REJECT_CHAIN_NAME, reject_commands_app_mp(cfg, uids, box_present, v6, app, caps.multiport, caps.connbytes_filter));
        if apply_lock_hit() {
            return fail.max(1);
        }
        if caps.filter
            && !ensure_hook(bin, "filter", REJECT_CHAIN_NAME, &reject_hook_check_command(), &reject_hook_command())
        {
            fail += 1;
        }
        if caps.filter {
            ensure_hook_order(bin, "filter", REJECT_CHAIN_NAME, &cfg.proxy_marks);
        }
    } else if caps.filter {
        invalidate_chain_hash(bin, "filter", REJECT_CHAIN_NAME);
        run_set(bin, &reject_teardown_commands(), true);
    }
    if apply_lock_hit() {
        return fail.max(1);
    }
    if cfg.dns_filter {
        fail += build("mangle", CHAIN_NAME_IN, inbound_commands(cfg, box_present, v6, caps.neg_dst));
        if caps.mangle
            && !ensure_hook(bin, "mangle", CHAIN_NAME_IN, &inbound_hook_check_command(), &inbound_hook_command())
        {
            fail += 1;
        }
    } else if caps.mangle {
        invalidate_chain_hash(bin, "mangle", CHAIN_NAME_IN);
        run_set(bin, &inbound_teardown_commands(), true);
    }
    if apply_lock_hit() {
        return fail.max(1);
    }
    // r211/r213: 本轮建链+hook 全成功 (fail==0) 时跳过
    // verify dump: restore 单事务 rc 与 ensure_hook 已证明
    // 链与跳转在位, 每链一次 -S exec 在挂 xkernel 7 万条
    // 的 filter 表上要全表解析, 是 apply 7.3s 的主项
    // (诊断1520 restore 合计只约 0.4s)。链被外部删/刷由
    // 60s chain_hooked 自愈兜底; force 重建轮 (上轮已
    // 证明不符) 照常 verify 确认修复。
    if !force && fail == 0 {
        return fail;
    }
    fail += verify_rules_app(bin, cfg, box_present, app);
    fail
}

pub fn run_set(bin: &str, cmds: &[Cmd], quiet: bool) -> i32 {
    let mut fails = 0i32;
    let mut first: Option<(Cmd, String, Vec<u8>)> = None;
    for (idx, args) in cmds.iter().enumerate() {
        let (out, res) = exec_combined(bin, args);
        if let Err(e) = res {
            // r136: 链已被删时剩余逐条必全失败 (diag 1619 149 条逐条
            // exec 烧几十秒)。立即中止, 剩余计入 fails 触发 rebuild。
            let out_s = String::from_utf8_lossy(&out);
            if e.msg.contains("signal 6") {
                // r194: filter abort 剩余逐条必全败, 立即中止
                if fails == 0 {
                    first = Some((args.clone(), e.msg.clone(), out.clone()));
                }
                fails += (cmds.len() - idx) as i32;
                break;
            }
            if note_lock_hit(&out) {
                // r175: 撞锁中止剩余逐条 (每条等满5s纯烧时间抢锁)
                if fails == 0 {
                    first = Some((args.clone(), e.msg.clone(), out.clone()));
                }
                fails += (cmds.len() - idx) as i32;
                break;
            }
            if !quiet && (out_s.contains("No chain/target") || out_s.contains("Couldn't find target")) {
                if fails == 0 {
                    first = Some((args.clone(), e.msg.clone(), out.clone()));
                }
                fails += (cmds.len() - idx) as i32;
                break;
            }
            let op = if args.len() >= 4 { args[3].as_str() } else { "" };
            if op == "-N" || quiet {
                continue;
            }
            if fails == 0 {
                first = Some((args.clone(), e.msg, out));
            }
            fails += 1;
        }
    }
    if fails > 0 {
        if let Some((args, err, out)) = first {
            crate::logf!(
                "iptables {}: {} rule(s) failed to install — cmd: {} {} — err: {} — stderr: {}",
                bin,
                fails,
                bin,
                args.join(" "),
                err,
                go_quote(String::from_utf8_lossy(&out).trim())
            );
        }
    }
    fails
}

pub fn reject_rule_want_caps(cfg: &Config, app: &[AppRuleEntry], v6: bool, caps: &FamilyCaps) -> usize {
    // r200: !reject 时规则改写 DROP 照常在位, want 不归零。
    if !caps.filter {
        return 0;
    }
    let mut want = 0usize;
    let blocks = app.iter().filter(|e| e.mode == AppRuleMode::Block).count();
    if blocks > 0 && caps.owner_filter {
        want += blocks;
    }
    if blocks > 0 && caps.mark_filter {
        want += 1;
    }
    if cfg.quic_mode == 1 {
        // r200: 与生成同集 (含 853/784 dot||doh)
        want += port_rule_count(quic_reject_ports(cfg).len(), caps.multiport);
    }
    if cfg.doh_filter {
        want += load_doh_nets(v6).len()
            * (port_rule_count(DOH_CIDR_TCP_PORTS.len(), caps.multiport)
                + port_rule_count(DOH_CIDR_UDP_PORTS.len(), caps.multiport));
    }
    want
}

pub fn mangle_queue_want_caps(cfg: &Config, caps: &FamilyCaps) -> usize {
    if !caps.mangle || !caps.nfqueue_mangle {
        return 0;
    }
    let mut want = 0usize;
    if cfg.dns_filter {
        // udp53 + tcp(53,5353,5355) + udp 5353/5355 (neg_dst
        // 不支持时无否定版, 条数不变, 与生成侧同口径)
        want += if caps.multiport { 2 } else { 4 };
        want += 2;
    }
    let sni_n = (if cfg.sni_filter || cfg.doh_filter { SNI_PORTS.len() } else { 0 })
        + if cfg.dot_filter { 1 } else { 0 };
    if sni_n > 0 {
        want += port_rule_count(sni_n, caps.multiport);
        // r202 全端口 TCP 嗅探条数与生成同口径
        want += crate::rules::allport_tcp_rules(caps.connbytes_mangle, caps.string_mangle, caps.multiport).len();
    }
    want
}

/// r209: verify 改单次 dump 校验。诊断1338: apply 5-13s,
/// restore 本身只 5-126ms, 时间全烧在 verify 逐条 -C
/// (DoH CIDR 每条一次 filter exec, filter 表挂 xkernel
/// 7 万条规则, 每 exec libiptc 全表解析)。现每
/// table/chain 只 -S dump 一次, 规则按 token 集合在
/// 同一行内匹配 (顺序无关, dump 的 ! 位置/REJECT 附带
/// --reject-with 都不影响); mark 十进制 a/b 与 dump
/// 十六进制 0xa/0xb 互认。判定口径与逐条 -C 等价:
/// 规则不在 dump 行里即 missing。
fn dump_token_variants(tok: &str) -> Vec<String> {
    let mut v = vec![tok.to_string()];
    if let Some((a, b)) = tok.split_once('/') {
        if let (Ok(x), Ok(y)) = (a.parse::<u64>(), b.parse::<u64>()) {
            v.push(format!("{x:#x}/{y:#x}"));
            // r210 诊断1404: dump 省略全掩码, connmark
            // --mark 1313996803/4294967295 在 dump 里是
            // 0x4e520003 (无 /0xffffffff)。r209 没认, 每轮
            // verify 假 missing -> 整链重建 -> install_failed,
            // 每 3 分钟 captive 变化就全链 churn 打断连接。
            if y == 0xffff_ffff {
                v.push(format!("{x:#x}"));
                v.push(x.to_string());
            }
        }
        // r210: IPv6 dump 规范压缩与生成侧写法不同
        // (2a02:6b8::feed:0ff/128 vs dump feed:ff/128),
        // 按地址值规范化互认, 前缀长度照带。
        if let Ok(ip) = a.parse::<std::net::Ipv6Addr>() {
            v.push(format!("{ip}/{b}"));
            if b == "128" {
                v.push(ip.to_string());
            }
        }
        if let Ok(ip) = a.parse::<std::net::Ipv4Addr>() {
            v.push(format!("{ip}/{b}"));
            if b == "32" {
                v.push(ip.to_string());
            }
        }
    } else if let Ok(x) = tok.parse::<u64>() {
        if x > 65535 {
            v.push(format!("{x:#x}"));
        }
    } else if let Ok(ip) = tok.parse::<std::net::Ipv6Addr>() {
        v.push(ip.to_string());
        v.push(format!("{ip}/128"));
    }
    v
}

fn dump_has_rule(dump: &str, chain: &str, rule: &[String]) -> bool {
    dump.lines().any(|line| {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 2 || toks[0] != "-A" || toks[1] != chain {
            return false;
        }
        rule.iter().all(|want| {
            dump_token_variants(want)
                .iter()
                .any(|v| toks.iter().any(|t| t == v))
        })
    })
}

fn verify_rules_app(bin: &str, cfg: &Config, box_present: bool, app: &[AppRuleEntry]) -> i32 {
    let caps = caps_for_family_cached(bin);
    let v6 = basename(bin) == "ip6tables";
    let mut fail = 0i32;
    // r209: dump 缓存 (table,chain) -> Option<文本>; None=读失败
    let mut dumps: HashMap<(String, String), Option<String>> = HashMap::new();
    let mut check = |table: &str, chain: &str, rule: &[String], fail: &mut i32| {
        if apply_lock_hit() || (table == "filter" && apply_abort_hit()) {
            return;
        }
        let gap = rule_feature_gap(table, rule, &caps);
        if !gap.is_empty() && gap != "reject" {
            return;
        }
        let want: Vec<String> = if gap == "reject" {
            // r200: 生成侧已改写 DROP, 校验查 DROP 版
            let mut r = rule.to_vec();
            rewrite_reject_to_drop(&mut r);
            r
        } else {
            rule.to_vec()
        };
        let key = (table.to_string(), chain.to_string());
        if !dumps.contains_key(&key) {
            let (out, res) = exec_output(bin, &s(&["-w", "-t", table, "-S", chain]));
            let val = match res {
                Ok(()) => Some(String::from_utf8_lossy(&out).into_owned()),
                Err(e) => {
                    note_lock_hit(&out);
                    crate::logf!(
                        "iptables {}: verify cannot list -t {} {} ({}): {}",
                        bin, table, chain, e.msg,
                        String::from_utf8_lossy(&out).trim()
                    );
                    None
                }
            };
            dumps.insert(key.clone(), val);
        }
        let present = dumps
            .get(&key)
            .and_then(|v| v.as_deref())
            .map(|d| dump_has_rule(d, chain, &want))
            .unwrap_or(false);
        if !present {
            crate::logf!(
                "iptables {}: missing rule -t {} -S {} {} (r209 dump verify)",
                bin, table, chain, rule.join(" ")
            );
            *fail += 1;
        }
    };
    // r170: extra 与生成侧同口径 (connbytes 时带包数限制参数),
    // 否则 -C 误报 missing 整链重建。
    let queue_rule_x = |proto: &str, port: u16, queue: u16, extra: &[String]| -> Vec<String> {
        let mut v = vec![
            "-p".into(), proto.into(), "--dport".into(), port.to_string(),
        ];
        v.extend(extra.iter().cloned());
        v.extend([
            "-j".into(), "NFQUEUE".into(), "--queue-num".into(), queue.to_string(),
            "--queue-bypass".into(),
        ]);
        v
    };
    let queue_rule = |proto: &str, port: u16, queue: u16| -> Vec<String> {
        queue_rule_x(proto, port, queue, &[])
    };
    // r166: 与生成侧同口径的 multiport 队列规则
    let mp_queue_rule_x = |proto: &str, ports: &[u16], queue: u16, extra: &[String]| -> Vec<String> {
        let mut v = vec![
            "-p".into(), proto.into(), "-m".into(), "multiport".into(),
            "--dports".into(), join_ports(ports),
        ];
        v.extend(extra.iter().cloned());
        v.extend([
            "-j".into(), "NFQUEUE".into(), "--queue-num".into(), queue.to_string(),
            "--queue-bypass".into(),
        ]);
        v
    };
    let mp_queue_rule = |proto: &str, ports: &[u16], queue: u16| -> Vec<String> {
        mp_queue_rule_x(proto, ports, queue, &[])
    };
    if caps.mangle && (cfg.dns_filter || cfg.sni_filter || cfg.dot_filter || cfg.doh_filter) {
        let want = mangle_queue_want_caps(cfg, &caps);
        if cfg.dns_filter {
            check("mangle", CHAIN_NAME, &queue_rule("udp", 53, QUEUE_DNS), &mut fail);
            if caps.multiport {
                check("mangle", CHAIN_NAME, &mp_queue_rule("tcp", &[53, 5353, 5355], QUEUE_DNS), &mut fail);
            } else {
                check("mangle", CHAIN_NAME, &queue_rule("tcp", 53, QUEUE_DNS), &mut fail);
                check("mangle", CHAIN_NAME, &queue_rule("tcp", 5353, QUEUE_DNS), &mut fail);
                check("mangle", CHAIN_NAME, &queue_rule("tcp", 5355, QUEUE_DNS), &mut fail);
            }
            let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
            for port in ["5353", "5355"] {
                // 与生成侧同口径: neg_dst 不支持时查无否定版,
                // 否则 check 被 feature-gap 跳过、缺规则查不出
                let rule: Vec<String> = if caps.neg_dst {
                    s(&["-p", "udp", "!", "-d", mc, "--dport", port, "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
                } else {
                    s(&["-p", "udp", "--dport", port, "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
                };
                check("mangle", CHAIN_NAME, &rule, &mut fail);
            }
        }
        {
            let mut sni_ports: Vec<u16> = Vec::new();
            if cfg.sni_filter || cfg.doh_filter {
                sni_ports.extend_from_slice(SNI_PORTS);
            }
            if cfg.dot_filter {
                sni_ports.push(DOT_PORT);
            }
            let sni_extra: Vec<String> = if caps.connbytes_mangle {
                connbytes_extra(SNI_QUEUE_CONN_PACKETS)
            } else {
                Vec::new()
            };
            if caps.multiport && sni_ports.len() > 1 {
                for chunk in sni_ports.chunks(15) {
                    check("mangle", CHAIN_NAME, &mp_queue_rule_x("tcp", chunk, QUEUE_SNI, &sni_extra), &mut fail);
                }
            } else {
                for port in &sni_ports {
                    check("mangle", CHAIN_NAME, &queue_rule_x("tcp", *port, QUEUE_SNI, &sni_extra), &mut fail);
                }
            }
        }
        {
            // r202 全端口 TCP 嗅探校验与生成同口径
            let sni_on = cfg.sni_filter || cfg.doh_filter || cfg.dot_filter;
            if sni_on {
                for r in crate::rules::allport_tcp_rules(caps.connbytes_mangle, caps.string_mangle, caps.multiport) {
                    check("mangle", CHAIN_NAME, &r, &mut fail);
                }
            }
        }
        let (out, res) = exec_output(bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME]));
        match res {
            Err(e) => {
                crate::logf!("iptables {}: cannot list {}: {}", bin, CHAIN_NAME, e.msg);
                fail += 1;
            }
            Ok(()) => {
                let got = String::from_utf8_lossy(&out).matches("NFQUEUE").count();
                if got < want {
                    crate::logf!(
                        "iptables {}: {} has {}/{} NFQUEUE rules — rules did not install",
                        bin, CHAIN_NAME, got, want
                    );
                    fail += 1;
                }
            }
        }
        check("mangle", "OUTPUT", &s(&["-j", CHAIN_NAME]), &mut fail);
        if cfg.dns_filter {
            let sport_rule = |port: &str| -> Vec<String> {
                vec![
                    "-p".into(), "udp".into(), "--sport".into(), port.into(),
                    "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                    QUEUE_DNS_RESP.to_string(), "--queue-bypass".into(),
                ]
            };
            check("mangle", CHAIN_NAME_IN, &sport_rule("53"), &mut fail);
            let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
            for port in ["5353", "5355"] {
                let rule: Vec<String> = if caps.neg_dst {
                    vec![
                        "-p".into(), "udp".into(), "!".into(), "-d".into(), mc.into(),
                        "--sport".into(), port.into(), "-j".into(), "NFQUEUE".into(),
                        "--queue-num".into(), QUEUE_DNS_RESP.to_string(), "--queue-bypass".into(),
                    ]
                } else {
                    vec![
                        "-p".into(), "udp".into(),
                        "--sport".into(), port.into(), "-j".into(), "NFQUEUE".into(),
                        "--queue-num".into(), QUEUE_DNS_RESP.to_string(), "--queue-bypass".into(),
                    ]
                };
                check("mangle", CHAIN_NAME_IN, &rule, &mut fail);
            }
            check(
                "mangle",
                CHAIN_NAME_IN,
                &vec![
                    "-m".into(), "connmark".into(), "--mark".into(),
                    format!("{CONN_MARK_PROXY_DNS}/4294967295"),
                    "-j".into(), "RETURN".into(),
                ],
                &mut fail,
            );
            // r155 诊断修：生成侧 proxy mark 豁免只在 Box 在跑时装
            // （rules.rs 三认门控），校验必须同口径——此前无条件查
            // 3 条 proxy-mark CONNMARK，Box 未起时误报 missing 并
            // 整链重建一遍（v4/v6 各一次，开机 rules 18s）。
            let proxy_marks: &[u32] = if box_present { &cfg.proxy_marks } else { &[] };
            for m in std::iter::once(SELF_MARK).chain(proxy_marks.iter().copied()) {
                if m == 0 {
                    continue;
                }
                // r191: 生成侧 r171 起 captive bypass mark 不装
                // CONNMARK/RETURN (探测包照常判定), 校验漏同
                // 口径——Box 在场+captive fix 开时每轮 apply
                // 必 missing 33554432 一条、v4/v6 整链重建一
                // 遍、rules.env install_failed (诊断 2148:
                // 21:43/21:46 两轮重建, 重建窗口判定入口缺席
                // = 拦截变差)。与 r182 同类生成/校验不一致。
                if box_present && cfg.wifi_captive_fix && m == crate::rules::CAPTIVE_BYPASS_MARK {
                    continue;
                }
                let mut rule: Vec<String> = if caps.multiport {
                    vec![
                        "-p".into(), "udp".into(), "-m".into(), "multiport".into(),
                        "--dports".into(), "53,5353,5355".into(),
                    ]
                } else {
                    vec!["-p".into(), "udp".into(), "--dport".into(), "53".into()]
                };
                // r182: r172 生成侧给 proxy-mark DNS CONNMARK 加了
                // owner uid0 (mark+uid 双认), 校验漏改仍查无 owner
                // 的旧形态——每轮 apply 必 missing 1 条、整链重建,
                // 链计数清零、v6 链半建, 旁路 hits/SNI 包数永远
                // 攒不够样本, 自检旁路恒跳过 (诊断 1954 vivo)。
                rule.extend([
                    "-m".into(), "mark".into(), "--mark".into(), format!("{m}/{m}"),
                    "-m".into(), "owner".into(), "--uid-owner".into(), "0".into(),
                    "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                    format!("{CONN_MARK_PROXY_DNS}/4294967295"),
                ]);
                check("mangle", CHAIN_NAME, &rule, &mut fail);
            }
            // r182: r171 生成侧 Box DNS 豁免只装非 root exempt uid
            // (uid0 回 capture_root 队列), 旧校验仍查 uid0 的
            // CONNMARK+RETURN——Box 在场时同样每轮误报 missing
            // 整链重建。非 root uid 校验侧无名单来源, 不查;
            // NFQUEUE 条数校验兜底判定入口完整性。
            // UDP 53/5353/5355 (neg_dst 不支持时无否定版, 条数
            // 不变) + TCP 53/5353/5355, 与生成侧同口径
            let want_in = if caps.nfqueue_mangle { 6 } else { 0 };
            let (out, res) = exec_output(bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME_IN]));
            match res {
                Err(e) => {
                    crate::logf!("iptables {}: cannot list {}: {}", bin, CHAIN_NAME_IN, e.msg);
                    fail += 1;
                }
                Ok(()) => {
                    let got = String::from_utf8_lossy(&out).matches("NFQUEUE").count();
                    if got < want_in {
                        crate::logf!(
                            "iptables {}: {} has {}/{} NFQUEUE rules — inbound DNS response judging did not install",
                            bin, CHAIN_NAME_IN, got, want_in
                        );
                        fail += 1;
                    }
                }
            }
            check("mangle", "INPUT", &s(&["-j", CHAIN_NAME_IN]), &mut fail);
        }
    }
    if caps.filter && need_reject_app(cfg, app) {
        let want = reject_rule_want_caps(cfg, app, v6, &caps);
        match cfg.quic_mode {
            1 => {
                // r200: 校验与生成同集 (含 853/784); target
                // 由 check 内改写 (REJECT 不支持查 DROP)。
                let ports = quic_reject_ports(cfg);
                if caps.multiport {
                    for chunk in ports.chunks(15) {
                        check(
                            "filter",
                            REJECT_CHAIN_NAME,
                            &vec![
                                "-p".into(), "udp".into(), "-m".into(), "multiport".into(),
                                "--dports".into(), join_ports(chunk),
                                "-j".into(), "REJECT".into(),
                            ],
                            &mut fail,
                        );
                    }
                } else {
                    for port in &ports {
                        check(
                            "filter",
                            REJECT_CHAIN_NAME,
                            &vec![
                                "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                                "-j".into(), "REJECT".into(),
                            ],
                            &mut fail,
                        );
                    }
                }
            }
            2 => {
                // 与生成侧同集 (853/784: dot||doh), 防 missing 整链重建
                let ports: Vec<u16> = quic_judge_ports(cfg);
                let quic_extra: Vec<String> = if caps.connbytes_filter {
                    connbytes_extra(QUIC_QUEUE_CONN_PACKETS)
                } else {
                    Vec::new()
                };
                if caps.multiport {
                    for chunk in ports.chunks(15) {
                        check("filter", REJECT_CHAIN_NAME, &mp_queue_rule_x("udp", chunk, QUEUE_QUIC, &quic_extra), &mut fail);
                    }
                } else {
                    for port in &ports {
                        check("filter", REJECT_CHAIN_NAME, &queue_rule_x("udp", *port, QUEUE_QUIC, &quic_extra), &mut fail);
                    }
                }
            }
            _ => {}
        }
        if cfg.doh_filter {
            for cidr in load_doh_nets(v6) {
                let rule: Vec<String> = if caps.multiport {
                    vec![
                        "-p".into(), "tcp".into(), "-m".into(), "multiport".into(),
                        "--dports".into(), join_ports(&DOH_CIDR_TCP_PORTS[..15.min(DOH_CIDR_TCP_PORTS.len())]),
                        "-d".into(), cidr, "-j".into(), "REJECT".into(),
                    ]
                } else {
                    vec![
                        "-p".into(), "tcp".into(), "--dport".into(), "443".into(),
                        "-d".into(), cidr, "-j".into(), "REJECT".into(),
                    ]
                };
                check("filter", REJECT_CHAIN_NAME, &rule, &mut fail);
            }
        }
        let (out, res) = exec_output(bin, &s(&["-w", "-t", "filter", "-S", REJECT_CHAIN_NAME]));
        match res {
            Err(e) => {
                crate::logf!("iptables {}: cannot list {} (filter): {}", bin, REJECT_CHAIN_NAME, e.msg);
                fail += 1;
            }
            Ok(()) => {
                let got = count_reject_rules(&String::from_utf8_lossy(&out), &caps);
                if got < want {
                    crate::logf!(
                        "iptables {}: {} has {}/{} {} rules in filter table — chain build incomplete (external flush/delete or lock contention?)",
                        bin, REJECT_CHAIN_NAME, got, want, reject_target(&caps)
                    );
                    fail += 1;
                }
            }
        }
        check("filter", "OUTPUT", &s(&["-j", REJECT_CHAIN_NAME]), &mut fail);
    }
    for e in app {
        let mark = if e.mode == AppRuleMode::Block { APP_BLOCK_MARK } else { APP_ALLOW_MARK };
        check(
            "mangle",
            CHAIN_NAME,
            &vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                "-j".into(), "MARK".into(), "--set-xmark".into(),
                format!("{mark}/{APP_MARK_MASK}"),
            ],
            &mut fail,
        );
        let target = if e.mode == AppRuleMode::Allow { "RETURN" } else { "REJECT" };
        check(
            "filter",
            REJECT_CHAIN_NAME,
            &vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                "-j".into(), target.into(),
            ],
            &mut fail,
        );
    }
    if !app.is_empty() && cfg.dns_filter {
        check(
            "mangle",
            CHAIN_NAME_IN,
            &vec![
                "-m".into(), "connmark".into(), "--mark".into(),
                format!("{CONN_MARK_APP_ALLOW_DNS}/4294967295"),
                "-j".into(), "RETURN".into(),
            ],
            &mut fail,
        );
        check(
            "mangle",
            CHAIN_NAME_IN,
            &vec![
                "-m".into(), "connmark".into(), "--mark".into(),
                format!("{CONN_MARK_APP_BLOCK_DNS}/4294967295"),
                "-j".into(), "DROP".into(),
            ],
            &mut fail,
        );
    }
    fail
}

const MAX_JUMP_DELETES: usize = 16;

fn delete_jump_loop(bin: &str, args: &[String]) {
    for _ in 0..MAX_JUMP_DELETES {
        if run_cmd(bin, args).is_err() {
            break;
        }
    }
}

pub fn clear_rules() {
    // r207: 清链后哈希缓存必须失效, 否则同进程下轮 apply
    // 同 cmds 会短路跳过、链不存在靠 verify+rebuild 才救回。
    clear_chain_hash_caches();
    let _guard = APPLY_MU.lock().unwrap_or_else(|e| e.into_inner());
    // r180 与 apply 同单飞; 等满仍忙也继续清 (停机必须清链,
    // gate 上限兜底不堆积)。
    let _flight = apply_single_flight();
    reap_orphan_iptables();
    for bin in iptables_bins() {
        delete_jump_loop(&bin, &s(&["-w", "-t", "mangle", "-D", "OUTPUT", "-j", CHAIN_NAME]));
        delete_jump_loop(&bin, &s(&["-w", "-t", "filter", "-D", "OUTPUT", "-j", REJECT_CHAIN_NAME]));
        delete_jump_loop(&bin, &s(&["-w", "-t", "mangle", "-D", "INPUT", "-j", CHAIN_NAME_IN]));
        for (table, chain) in [
            ("mangle", CHAIN_NAME),
            ("mangle", CHAIN_NAME_IN),
            ("filter", REJECT_CHAIN_NAME),
            ("mangle", PROBE_CHAIN),
            ("filter", PROBE_CHAIN),
        ] {
            let _ = run_cmd(&bin, &s(&["-w", "-t", table, "-F", chain]));
            let _ = run_cmd(&bin, &s(&["-w", "-t", table, "-X", chain]));
        }
    }
}

pub fn chains_gone() -> bool {
    let bins = iptables_bins();
    if bins.is_empty() {
        return false;
    }
    for bin in &bins {
        if run_cmd(bin, &hook_check_command()).is_ok() {
            return false;
        }
        if run_cmd(bin, &reject_hook_check_command()).is_ok() {
            return false;
        }
        if run_cmd(bin, &inbound_hook_check_command()).is_ok() {
            return false;
        }
        if run_cmd(bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME])).is_ok() {
            return false;
        }
        if run_cmd(bin, &s(&["-w", "-t", "mangle", "-S", CHAIN_NAME_IN])).is_ok() {
            return false;
        }
        if run_cmd(bin, &s(&["-w", "-t", "filter", "-S", REJECT_CHAIN_NAME])).is_ok() {
            return false;
        }
    }
    true
}

fn chain_listing_has(listing: &str, frags: &[String]) -> bool {
    listing.lines().any(|line| frags.iter().all(|f| line.contains(f.as_str())))
}

/// r166: 队列规则端口匹配, 兼容 --dport 443 与 --dports 443,8443,...
fn listing_has_queue(listing: &str, proto: &str, port: u16, queue: u16) -> bool {
    listing.lines().any(|line| {
        if !line.contains(&format!("-p {proto} "))
            || !line.contains("-j NFQUEUE")
            || !line.contains(&format!("--queue-num {queue}"))
        {
            return false;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        f.windows(2).any(|w| {
            (w[0] == "--dport" && w[1] == port.to_string())
                || (w[0] == "--dports"
                    && w[1].split(',').any(|p| p == port.to_string()))
        })
    })
}

fn listing_has_block_port(listing: &str, proto: &str, port: u16, target: &str) -> bool {
    listing.lines().any(|line| {
        if !line.contains(&format!("-p {proto} ")) || !line.contains(&format!("-j {target}")) {
            return false;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        f.windows(2).any(|w| {
            (w[0] == "--dport" && w[1] == port.to_string())
                || (w[0] == "--dports"
                    && w[1].split(',').any(|p| p == port.to_string()))
        })
    })
}

pub fn chain_hooked(cfg: &Config) -> bool {
    let bins = iptables_bins();
    if bins.is_empty() {
        return false;
    }
    let app = crate::apprules::load_app_rule_entries(&crate::paths::data_dir());
    for bin in &bins {
        let caps = caps_for_family_cached(bin);
        let list = |table: &str, chain: &str| -> Option<String> {
            let (out, res) = exec_output(bin, &s(&["-w", "-t", table, "-S", chain]));
            res.ok().map(|_| String::from_utf8_lossy(&out).into_owned())
        };
        if caps.mangle {
            let Some(out) = list("mangle", "OUTPUT") else { return false };
            if !chain_listing_has(&out, &[format!("-j {CHAIN_NAME}")]) {
                return false;
            }
            // r154: 链序违规（Box 跳转在本模块之前）也算未挂好，
            // daemon 自愈重挂时 ensure_hook_order 会搬回。
            if crate::boxproxy::output_order_insert_pos(&out, &[CHAIN_NAME], &cfg.proxy_marks)
                .is_some()
            {
                return false;
            }
            let Some(chain) = list("mangle", CHAIN_NAME) else { return false };
            if !app.is_empty()
                && caps.owner_mangle
                && caps.mark_target
                && !chain_listing_has(&chain, &["-j MARK".to_string()])
            {
                return false;
            }
            if caps.nfqueue_mangle && cfg.dns_filter && !listing_has_queue(&chain, "udp", 53, QUEUE_DNS) {
                return false;
            }
            if caps.nfqueue_mangle && cfg.sni_filter && !listing_has_queue(&chain, "tcp", 443, QUEUE_SNI) {
                return false;
            }
            if caps.nfqueue_mangle && cfg.dot_filter && !listing_has_queue(&chain, "tcp", DOT_PORT, QUEUE_SNI) {
                return false;
            }
            if chain.matches("NFQUEUE").count() < mangle_queue_want_caps(cfg, &caps) {
                return false;
            }
            if cfg.dns_filter {
                let Some(inp) = list("mangle", "INPUT") else { return false };
                if !chain_listing_has(&inp, &[format!("-j {CHAIN_NAME_IN}")]) {
                    return false;
                }
                if caps.nfqueue_mangle {
                    let Some(chain_in) = list("mangle", CHAIN_NAME_IN) else { return false };
                    if !chain_listing_has(
                        &chain_in,
                        &[
                            "-p udp ".to_string(),
                            "--sport 53 ".to_string(),
                            "-j NFQUEUE".to_string(),
                            format!("--queue-num {QUEUE_DNS_RESP}"),
                        ],
                    ) {
                        return false;
                    }
                }
            }
        }
        if caps.filter && need_reject_app(cfg, &app) {
            let Some(fout) = list("filter", "OUTPUT") else { return false };
            if !chain_listing_has(&fout, &[format!("-j {REJECT_CHAIN_NAME}")]) {
                return false;
            }
            if crate::boxproxy::output_order_insert_pos(&fout, &[REJECT_CHAIN_NAME], &cfg.proxy_marks)
                .is_some()
            {
                return false;
            }
            let Some(rej) = list("filter", REJECT_CHAIN_NAME) else { return false };
            if caps.owner_filter {
                for e in &app {
                    if !chain_listing_has(&rej, &[format!("--uid-owner {}", e.uid)]) {
                        return false;
                    }
                }
            }
            match cfg.quic_mode {
                2 => {
                    if caps.nfqueue_filter && !listing_has_queue(&rej, "udp", 443, QUEUE_QUIC) {
                        return false;
                    }
                }
                1 => {
                    // r200: REJECT 不支持时查 DROP 版
                    if !listing_has_block_port(&rej, "udp", 443, reject_target(&caps)) {
                        return false;
                    }
                }
                _ => {}
            }
            if count_reject_rules(&rej, &caps)
                < reject_rule_want_caps(cfg, &app, basename(bin) == "ip6tables", &caps)
            {
                return false;
            }
        }
    }
    true
}

/// r207: 改 no-op。旧版 conntrack -D --mark 整表删带判定
/// connmark 的条目, 会连带杀掉抖音等长连接 (条目删了
/// 后续包被当新连接/无 NAT 映射, 短暂无网)。判定缓存
/// 不再靠删条目失效: 旧 connmark 随连接自然消亡, 新
/// 连接按新规则重新判定; app 规则变更已有 mark 守卫
/// (r165: allow/block 互斥守卫不吃旧 connmark)。保留
/// 函数签名, 调用方 (daemon clearDecisionCaches) 不变。
pub fn conntrack_delete_connmark(_mark: u32) {}

#[cfg(test)]
mod gate_tests {
    use super::*;
    #[test]
    fn gate_caps_at_two_and_aborts_third() {
        let dir = std::env::temp_dir().join(format!("nora-ipt-gate-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::env::set_var("NORA_IPT_GATE_DIR", &dir);
        let a = ipt_slot_wait(Duration::from_millis(200));
        let b = ipt_slot_wait(Duration::from_millis(200));
        assert!(a.is_some() && b.is_some(), "前两个槽应拿到");
        let t = std::time::Instant::now();
        let c = ipt_slot_wait(Duration::from_millis(300));
        assert!(c.is_none(), "第三个应撞门控中止不 spawn");
        assert!(t.elapsed() >= Duration::from_millis(250));
        drop(a);
        let d = ipt_slot_wait(Duration::from_millis(500));
        assert!(d.is_some(), "释放后应能拿到");
        drop(b);
        drop(d);
        std::env::remove_var("NORA_IPT_GATE_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn stale_generation_match() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // 旧代看护/守护/wrapper 全认 (含 temproot 轨)
        assert!(stale_argv_match(&v(&["/data/adb/modules/nora_adblock/nora-adblockd", "watchdog"]), false, false));
        assert!(stale_argv_match(&v(&["/data/adb/nora_adblock_temproot/bin/nora-adblockd-arm64", "--start"]), false, false));
        assert!(stale_argv_match(&v(&["/system/bin/sh", "/data/adb/modules/nora_adblock/service.sh"]), false, false));
        // deleted_only 只认 exe 已替换
        assert!(!stale_argv_match(&v(&["/data/adb/modules/nora_adblock/nora-adblockd", "--start"]), false, true));
        assert!(stale_argv_match(&v(&["/data/adb/modules/nora_adblock/nora-adblockd", "--start"]), true, true));
        // 不误杀: 别人二进制、面板子命令、iptables 本体
        assert!(!stale_argv_match(&v(&["/data/adb/modules/other/nora-adblockd", "watchdog"]), false, false));
        assert!(!stale_argv_match(&v(&["/data/adb/modules/nora_adblock/nora-adblockd", "panel"]), false, false));
        assert!(!stale_argv_match(&v(&["iptables", "-w", "5"]), false, false));
    }
    #[test]
    fn neg_dst_fallback_same_queue_count() {
        // neg_dst 不支持时 5353/5355 无否定版入队, 队列条数与
        // 支持时相等 (生成/校验同口径), 且不算 degraded。
        let cfg = Config::default();
        assert!(cfg.dns_filter);
        let mut caps = all_family_caps();
        caps.neg_dst = true;
        let want_neg = mangle_queue_want_caps(&cfg, &caps);
        caps.neg_dst = false;
        assert_eq!(mangle_queue_want_caps(&cfg, &caps), want_neg);
        assert!(!caps.degraded_names().contains(&"negated-dst"));
    }
    #[test]
    fn restore_input_generation_r207() {
        let cmds: Cmds = vec![
            s(&["-w", "-t", "filter", "-F", "NORA_ADBLOCK_REJ"]),
            s(&["-w", "-t", "filter", "-A", "NORA_ADBLOCK_REJ", "-o", "lo", "-j", "RETURN"]),
            s(&["-w", "-t", "filter", "-A", "NORA_ADBLOCK_REJ", "-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "443", "-j", "REJECT"]),
            s(&["-w", "-t", "filter", "-A", "NORA_ADBLOCK_REJ", "-p", "tcp", "-m", "string", "--algo", "bm", "--hex-string", "|160301|", "-j", "NFQUEUE", "--queue-num", "1", "--queue-bypass"]),
        ];
        assert_eq!(
            restore_input("filter", "NORA_ADBLOCK_REJ", &cmds).unwrap(),
            "*filter\n:NORA_ADBLOCK_REJ - [0:0]\n-F NORA_ADBLOCK_REJ\n\
             -A NORA_ADBLOCK_REJ -o lo -j RETURN\n\
             -A NORA_ADBLOCK_REJ -p udp ! -d 224.0.0.0/4 --dport 443 -j REJECT\n\
             -A NORA_ADBLOCK_REJ -p tcp -m string --algo bm --hex-string |160301| -j NFQUEUE --queue-num 1 --queue-bypass\n\
             COMMIT\n"
        );
        // 空 cmds: 只声明链 (建空链, 与 ensure_chain 同效)
        assert_eq!(
            restore_input("mangle", "NORA_ADBLOCK", &[]).unwrap(),
            "*mangle\n:NORA_ADBLOCK - [0:0]\nCOMMIT\n"
        );
        // 形态不合一律 None 回退逐条: 错 table/chain、-D/-I
        // 操作、-F 带参、参数含空白/引号、链名非法字符
        let bad: Vec<Cmds> = vec![
            vec![s(&["-w", "-t", "mangle", "-A", "NORA_ADBLOCK_REJ", "-j", "RETURN"])],
            vec![s(&["-w", "-t", "filter", "-A", "OTHER", "-j", "RETURN"])],
            vec![s(&["-w", "-t", "filter", "-D", "NORA_ADBLOCK_REJ", "-j", "RETURN"])],
            vec![s(&["-w", "-t", "filter", "-I", "NORA_ADBLOCK_REJ", "1", "-j", "RETURN"])],
            vec![s(&["-w", "-t", "filter", "-F", "NORA_ADBLOCK_REJ", "extra"])],
            vec![s(&["-w", "-t", "filter", "-A", "NORA_ADBLOCK_REJ", "--comment", "a b", "-j", "RETURN"])],
            vec![s(&["-w", "-t", "filter", "-A", "NORA_ADBLOCK_REJ", "--comment", "\"x\"", "-j", "RETURN"])],
            vec![s(&["-t", "filter", "-A", "NORA_ADBLOCK_REJ", "-j", "RETURN"])],
        ];
        for c in &bad {
            assert!(restore_input("filter", "NORA_ADBLOCK_REJ", c).is_none(), "{c:?}");
        }
        assert!(restore_input("filter", "BAD-CHAIN", &[]).is_none());
        assert!(restore_input("filter", "", &[]).is_none());
    }
    #[test]
    fn cmds_hash_and_skip_logic_r207() {
        let a: Cmds = vec![
            s(&["-w", "-t", "mangle", "-F", "NORA_ADBLOCK"]),
            s(&["-w", "-t", "mangle", "-A", "NORA_ADBLOCK", "-j", "RETURN"]),
        ];
        let b = a.clone();
        assert_eq!(cmds_hash(&a), cmds_hash(&b));
        // 顺序/内容变化哈希必变
        let mut c = a.clone();
        c.swap(0, 1);
        assert_ne!(cmds_hash(&a), cmds_hash(&c));
        let mut d = a.clone();
        d[1].push("extra".into());
        assert_ne!(cmds_hash(&a), cmds_hash(&d));
        // 参数边界不撞: ("ab","c") vs ("a","bc")
        assert_ne!(
            cmds_hash(&vec![s(&["ab", "c"])]),
            cmds_hash(&vec![s(&["a", "bc"])])
        );
        // 短路纯逻辑: 成功记 -> 同哈希跳过, force 绕过,
        // 异哈希/异 key 不跳, 失败清记后不跳
        let key: ChainKey = ("iptables".into(), "mangle".into(), "NORA_ADBLOCK".into());
        let key6: ChainKey = ("ip6tables".into(), "mangle".into(), "NORA_ADBLOCK".into());
        let h = cmds_hash(&a);
        let mut map: HashMap<ChainKey, u64> = HashMap::new();
        assert!(!hash_should_skip(&map, &key, h, false));
        hash_record(&mut map, key.clone(), h, true);
        assert!(hash_should_skip(&map, &key, h, false));
        assert!(!hash_should_skip(&map, &key, h, true), "rebuild force 必须绕过");
        assert!(!hash_should_skip(&map, &key, h ^ 1, false));
        assert!(!hash_should_skip(&map, &key6, h, false));
        hash_record(&mut map, key.clone(), h, false);
        assert!(!hash_should_skip(&map, &key, h, false), "失败清记下轮必重建");
    }
    #[test]
    fn dump_has_rule_r209() {
        let dump = "-N NORA_ADBLOCK\n\
            -A NORA_ADBLOCK -p udp -m udp --dport 53 -j NFQUEUE --queue-num 0 --queue-bypass\n\
            -A NORA_ADBLOCK ! -d 224.0.0.0/4 -p udp -m udp --dport 5353 -j NFQUEUE --queue-num 0 --queue-bypass\n\
            -A NORA_ADBLOCK -p udp -m multiport --dports 53,5353,5355 -m mark --mark 0x4e500000/0x4e500000 -m owner --uid-owner 0 -j CONNMARK --set-xmark 0x4e520003/0xffffffff\n\
            -A NORA_ADBLOCK_IN -m connmark --mark 0x4e520003 -j RETURN\n\
            -A NORA_ADBLOCK_REJ -d 2a02:6b8::feed:ff/128 -p tcp -m multiport --dports 80,443 -j REJECT --reject-with icmp6-port-unreachable\n\
            -A OUTPUT -j NORA_ADBLOCK\n";
        assert!(dump_has_rule(dump, "NORA_ADBLOCK",
            &s(&["-p", "udp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])));
        // 否定位置不同仍认
        assert!(dump_has_rule(dump, "NORA_ADBLOCK",
            &s(&["-p", "udp", "!", "-d", "224.0.0.0/4", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])));
        // mark 十进制 vs dump 十六进制
        assert!(dump_has_rule(dump, "NORA_ADBLOCK",
            &s(&["-p", "udp", "-m", "multiport", "--dports", "53,5353,5355",
                 "-m", "mark", "--mark", "1313865728/1313865728",
                 "-m", "owner", "--uid-owner", "0",
                 "-j", "CONNMARK", "--set-xmark", "1313996803/4294967295"])));
        assert!(dump_has_rule(dump, "OUTPUT", &s(&["-j", "NORA_ADBLOCK"])));
        // r210 诊断1404: 全掩码省略 + IPv6 压缩写法互认
        assert!(dump_has_rule(dump, "NORA_ADBLOCK_IN",
            &s(&["-m", "connmark", "--mark", "1313996803/4294967295", "-j", "RETURN"])));
        assert!(dump_has_rule(dump, "NORA_ADBLOCK_REJ",
            &s(&["-p", "tcp", "-m", "multiport", "--dports", "80,443",
                 "-d", "2a02:6b8::feed:0ff/128", "-j", "REJECT"])));
        // 错 mark/错地址不误认
        assert!(!dump_has_rule(dump, "NORA_ADBLOCK_IN",
            &s(&["-m", "connmark", "--mark", "1313996804/4294967295", "-j", "RETURN"])));
        // 缺规则/错链不误认
        assert!(!dump_has_rule(dump, "NORA_ADBLOCK",
            &s(&["-p", "tcp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])));
        assert!(!dump_has_rule(dump, "OTHER", &s(&["-j", "NORA_ADBLOCK"])));
    }
    #[test]
    fn is_ipt_bin_covers_restore() {
        assert!(is_ipt_bin("iptables"));
        assert!(is_ipt_bin("/system/bin/ip6tables-restore"));
        assert!(!is_ipt_bin("ipset"));
        assert!(!is_ipt_bin("nft"));
    }
}
