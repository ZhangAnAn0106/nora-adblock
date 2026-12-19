//! IP 拦截层本体（原 ipblk.sh 3766 行 + adblock.sh 的 iprev-*/mode-converge
//! dispatch 语义）全 Rust 实现。本模块内部绝不调用 adblock.sh / ipblk.sh：
//! 后台任务一律 self-exec 本二进制子命令（经 --detach 关继承 fd），建表
//! 仍走外部 nora-ipblock 二进制（与 shell 版同分工），内核操作走
//! iptables/ip6tables/ipset/nft/ip/settings/busybox 外部命令 argv exec。
//!
//! 状态文件/链名/后端顺序/档位语义与 shell 版逐项对齐：
//!   - 数据目录 DATA（NORA_DATA_DIR/NORA_ADBLOCK_DIR 覆盖，缺省
//!     $MODDIR/data）、名单目录 LISTDIR（NORA_LIST_DIR 覆盖）
//!   - ipblk.apply / ipblk.backend(cache_ver=5) / ipblock.list /
//!     ipblock.state / ipblk.scope / ipblk.quicguard / ipblk.net /
//!     ipblock.fallback / ipblk.refresh.{pid,lock,log,done,prev} /
//!     ipblk.sync.lock / nora_tick.lock / .ipblk.* 戳与缓存同名同格式
//!   - 链：NORA_AD_IP{,6}{,_t,_n} 入口 + 分桶子链 <P>_<a|t|n><hex>、
//!     NORA_APP_UID{,6}、NORA_AD_443{,_6}、NORA_AD_DOQ{,6}、
//!     NORA_QUIC_IP{4,6}（旧代清理）、探测链 NORA_QP_*；
//!     ipset 集合 NORA_AD_IP{,6}{,_t}、nft 表 inet nora_quic_ip
//!   - 后端 ipset > nft > iptables 分桶 > none，探测真建真挂、结果落盘
//!     缓存，status/diag 只读缓存不真探
//!   - 档位 IPBLK_MODE 单一事实来源（0 关 / 1 拒绝 / 2 IP 拦截），
//!     ENABLED 精确门（缺键/空=开，显式值只有 "1" 开）
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// r200: SCOPE bump 强制重装 (旧 12 端口链收敛到 25)。
pub const SCOPE: &str = "udp443+tcp443+alt-https-25-r200";
// r200: IP scope 与 rules QUIC_PORTS 对齐 25 端口 (旧 12:
// 4433/4443/7443/8001/8082/8088/8090/8444/8880/9001/9090/
// 10080/10443 上 IP 层缺席, ECH/无 SNI 时整段漏)。
// tcp 同集 (SNI 表另含 80/3128 明文口, IP 层不扩到明文)。
pub const GUARD_PORTS: [u16; 25] = [
    443, 8443, 2053, 2083, 2087, 2096, 9443, 8080, 8888, 8000,
    8081, 9000, 4433, 4443, 7443, 8001, 8082, 8088, 8090, 8444,
    8880, 9001, 9090, 10080, 10443,
];
pub const SCOPE_ITEMS: [(&str, u16); 50] = [
    ("udp", 443), ("udp", 8443), ("udp", 2053), ("udp", 2083),
    ("udp", 2087), ("udp", 2096), ("udp", 9443), ("udp", 8080),
    ("udp", 8888), ("udp", 8000), ("udp", 8081), ("udp", 9000),
    ("udp", 4433), ("udp", 4443), ("udp", 7443), ("udp", 8001),
    ("udp", 8082), ("udp", 8088), ("udp", 8090), ("udp", 8444),
    ("udp", 8880), ("udp", 9001), ("udp", 9090), ("udp", 10080),
    ("udp", 10443),
    ("tcp", 443), ("tcp", 8443), ("tcp", 2053), ("tcp", 2083),
    ("tcp", 2087), ("tcp", 2096), ("tcp", 9443), ("tcp", 8080),
    ("tcp", 8888), ("tcp", 8000), ("tcp", 8081), ("tcp", 9000),
    ("tcp", 4433), ("tcp", 4443), ("tcp", 7443), ("tcp", 8001),
    ("tcp", 8082), ("tcp", 8088), ("tcp", 8090), ("tcp", 8444),
    ("tcp", 8880), ("tcp", 9001), ("tcp", 9090), ("tcp", 10080),
    ("tcp", 10443),
];
/// r200: multiport 上限 15 分片 (25 -> 15+10), 生成/校验/
/// 清理同口径。返回每片 csv。
pub fn guard_port_chunks() -> Vec<String> {
    GUARD_PORTS
        .chunks(15)
        .map(|c| c.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","))
        .collect()
}
/// r213: 从 `iptables -t filter -S OUTPUT` dump 解析已挂的
/// (proto, dport) -> chain 跳转集, 供 ipt_ensure_jumps 单次
/// dump 判缺失 (旧版 50 条逐条 -C)。
pub fn parse_output_jumps(dump: &str, chain: &str) -> std::collections::HashSet<(String, u16)> {
    let mut out = std::collections::HashSet::new();
    for line in dump.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[0] != "-A" || f[1] != "OUTPUT" {
            continue;
        }
        let mut proto = "";
        let mut dport: Option<u16> = None;
        let mut target = "";
        let mut i = 2;
        while i < f.len() {
            match f[i] {
                "-p" if i + 1 < f.len() => {
                    proto = f[i + 1];
                    i += 2;
                }
                "--dport" if i + 1 < f.len() => {
                    dport = f[i + 1].parse().ok();
                    i += 2;
                }
                "-j" if i + 1 < f.len() => {
                    target = f[i + 1];
                    i += 2;
                }
                _ => i += 1,
            }
        }
        if target == chain {
            if let Some(p) = dport {
                if !proto.is_empty() {
                    out.insert((proto.to_string(), p));
                }
            }
        }
    }
    out
}

const DOQ_PORTS: [u16; 2] = [853, 784];
const BOX_MARKS: [u32; 3] = [16777216, 33554432, 50331648];
// r155: v4->v5，旧缓存 backend=ebpf 失效重探（另 module_code
// 315->316 本身也使旧缓存作废，双保险）
const BACKEND_CACHE_VER: &str = "12"; // r205 自研集合优先, 强制重探
const NET_MARK: &str = "0x51b0";

// ================= 上下文 =================

#[derive(Clone)]
pub struct Ctx {
    pub moddir: PathBuf,
    pub data: PathBuf,
    pub listdir: PathBuf,
    which_cache: RefCell<HashMap<String, Option<PathBuf>>>,
    lock_ok_cache: RefCell<Option<(u64, bool)>>,
}

fn env_path(k: &str) -> Option<PathBuf> {
    std::env::var(k).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn moddir_resolve() -> PathBuf {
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
    pub fn resolve() -> Ctx {
        let moddir = moddir_resolve();
        let data = env_path("NORA_DATA_DIR")
            .or_else(|| env_path("NORA_ADBLOCK_DIR"))
            .unwrap_or_else(|| moddir.join("data"));
        let listdir = env_path("NORA_LIST_DIR").unwrap_or_else(|| data.join("lists"));
        Ctx::with_dirs(moddir, data, listdir)
    }
    pub fn with_dirs(moddir: PathBuf, data: PathBuf, listdir: PathBuf) -> Ctx {
        Ctx {
            moddir,
            data,
            listdir,
            which_cache: RefCell::new(HashMap::new()),
            lock_ok_cache: RefCell::new(None),
        }
    }
    fn d(&self, name: &str) -> PathBuf {
        // r222: 裸文件名按中央分类进 lists/run/log (顶层必需不动)
        crate::paths::data_path(&self.data, name)
    }
    fn self_exe(&self) -> PathBuf {
        let top = self.moddir.join("nora-adblockd");
        let fb = if top.is_file() { top } else { self.moddir.join("bin/nora-adblockd-arm64") };
        crate::util::self_exe_path(&fb)
    }
    /// detached self-exec 子命令（--detach: setsid+关 fd+0/1/2=/dev/null，
    /// exec 后 pid 不变）。返回 worker pid。
    pub fn spawn_self_detached(&self, args: &[&str], envs: &[(&str, &str)]) -> Option<i32> {
        if std::env::var("NORA_NO_DETACH").map(|v| v == "1").unwrap_or(false) {
            return None;
        }
        let exe = self.self_exe();
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--detach").arg("--").arg(&exe);
        for a in args {
            cmd.arg(a);
        }
        cmd.env("NORA_MODDIR", &self.moddir)
            .env("NORA_DATA_DIR", &self.data)
            .env("NORA_ADBLOCK_DIR", &self.data)
            .env("NORA_LIST_DIR", &self.listdir)
            .env("NORA_ADBLOCK_MODULE_PROP", self.moddir.join("module.prop"));
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd.spawn().ok().map(|c| c.id() as i32)
    }
}

// ================= 基础工具 =================

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
fn uptime_s() -> u64 {
    crate::sys::uptime_secs()
}
/// nora_now：本地时间串；时钟未就绪（年<2024）写 clock-not-ready(+Ns)。
fn now_stamp() -> String {
    let e = now_epoch();
    let s = crate::tz::format_local(e);
    let year: i64 = s.get(..4).and_then(|y| y.parse().ok()).unwrap_or(0);
    if year < 2024 {
        format!("clock-not-ready(+{}s)", uptime_s())
    } else {
        s
    }
}
fn read_lossy(p: &Path) -> String {
    std::fs::read(p).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
fn write_text(p: &Path, s: &str) {
    crate::paths::ensure_parent(p);
    let _ = std::fs::write(p, s);
}
fn write_atomic(p: &Path, s: &str) {
    let _ = crate::util::write_file_atomic(p, s.as_bytes());
}
fn mtime_epoch(p: &Path) -> i64 {
    std::fs::metadata(p).map(|m| m.mtime()).unwrap_or(0)
}
fn file_sig(p: &Path) -> String {
    match std::fs::metadata(p) {
        Ok(m) => format!("{}-{}", m.mtime(), m.len()),
        Err(_) => String::new(),
    }
}
fn parse_i64(s: &str) -> i64 {
    s.trim().parse().unwrap_or(0)
}
fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
/// kv 文件读（首个匹配键，剥 CR）；文件不存在回空串。
fn kv_get_file(p: &Path, key: &str) -> String {
    for line in read_lossy(p).lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k == key {
                return v.trim_end_matches('\r').to_string();
            }
        }
    }
    String::new()
}
fn kv_map_file(p: &Path) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in read_lossy(p).lines() {
        if let Some((k, v)) = line.split_once('=') {
            m.entry(k.to_string()).or_insert_with(|| v.trim_end_matches('\r').to_string());
        }
    }
    m
}
fn pid_alive(pid: i32) -> bool {
    pid > 0 && unsafe { crate::sys::kill(pid, 0) } == 0
}
fn proc_cmdline_str(pid: i32) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
        .unwrap_or_default()
}
fn token() -> String {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}-{}-{:x}", std::process::id(), now_epoch(), n & 0xffff_ffff)
}
/// POSIX cksum（CRC-32/CKSUM + 长度尾巴），输出 "<crc>-<len>" 与
/// shell `cksum | awk '{print $1"-"$2}'` 同值（app_sig/list_hash 判重灌）。
fn cksum_bytes(data: &[u8]) -> String {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = (i as u32) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04c1_1db7 } else { c << 1 };
            }
            *e = c;
        }
        t
    });
    let mut crc: u32 = 0;
    for &b in data {
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
    }
    let mut len = data.len() as u64;
    while len > 0 {
        let b = (len & 0xff) as u8;
        crc = (crc << 8) ^ table[(((crc >> 24) as u8) ^ b) as usize];
        len >>= 8;
    }
    format!("{}-{}", !crc, data.len())
}
fn cksum_file(p: &Path) -> String {
    match std::fs::read(p) {
        Ok(b) => cksum_bytes(&b),
        Err(_) => String::new(),
    }
}

// ================= 外部命令 =================

pub struct Out {
    pub rc: i32,
    pub stdout: String,
    pub stderr: String,
}
impl Out {
    fn fail() -> Out {
        Out { rc: 127, stdout: String::new(), stderr: String::new() }
    }
    fn ok(&self) -> bool {
        self.rc == 0
    }
    fn first_line(&self) -> String {
        let s = if self.stderr.trim().is_empty() { &self.stdout } else { &self.stderr };
        s.lines().next().unwrap_or("").trim().to_string()
    }
}

static WORKER_SIG: AtomicI32 = AtomicI32::new(0);
extern "C" fn worker_sig_handler(sig: i32) {
    WORKER_SIG.store(sig, Ordering::SeqCst);
}

impl Ctx {
    /// ipblk_which：系统目录优先，再 PATH（含 ksu/magisk 补位）。
    fn which(&self, name: &str) -> Option<PathBuf> {
        if name.contains('/') {
            let p = PathBuf::from(name);
            return is_exec(&p).then_some(p);
        }
        if let Some(v) = self.which_cache.borrow().get(name) {
            return v.clone();
        }
        let mut found = None;
        let mut dirs: Vec<PathBuf> = [
            "/system/bin", "/system/xbin", "/vendor/bin", "/system/sbin", "/sbin",
            "/usr/bin", "/usr/sbin", "/data/adb/ksu/bin", "/data/adb/magisk",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        dirs.insert(3, self.moddir.join("system/bin"));
        if let Ok(path) = std::env::var("PATH") {
            for d in path.split(':') {
                if !d.is_empty() {
                    dirs.push(PathBuf::from(d));
                }
            }
        }
        for d in dirs {
            let p = d.join(name);
            if is_exec(&p) {
                found = Some(p);
                break;
            }
        }
        self.which_cache.borrow_mut().insert(name.to_string(), found.clone());
        found
    }
    fn has(&self, name: &str) -> bool {
        self.which(name).is_some()
    }
    fn run(&self, prog: &str, args: &[&str]) -> Out {
        self.run_env(prog, args, None, &[], None)
    }
    fn run_stdin(&self, prog: &str, args: &[&str], stdin: &[u8]) -> Out {
        self.run_env(prog, args, Some(stdin), &[], None)
    }
    /// argv exec（绝不拼 shell 字符串）；stdin/stdout/stderr 全管道并行
    /// 读写防塞满；timeout 到期杀子进程 rc=124（shell timeout 口径）。
    fn run_env(
        &self,
        prog: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
        envs: &[(&str, &str)],
        timeout: Option<Duration>,
    ) -> Out {
        // r180 跨进程 gate: 拿不到槽不 spawn, 按撞锁失败回
        // (restore/逐条上层已有撞锁放弃本轮口径)。
        let _slot = if crate::ipt::is_ipt_bin(prog) {
            match crate::ipt::ipt_slot_wait(Duration::from_secs(15)) {
                Some(g) => Some(g),
                None => return Out { rc: 4, stdout: String::new(),
                    stderr: "xtables lock: iptables gate busy (r180 single-flight abort)".into() },
            }
        } else { None };
        let Some(path) = self.which(prog) else { return Out::fail() };
        let mut cmd = std::process::Command::new(&path);
        cmd.args(args)
            .env("NORA_MODDIR", &self.moddir)
            .env("NORA_DATA_DIR", &self.data)
            .env("NORA_ADBLOCK_DIR", &self.data)
            .env("NORA_LIST_DIR", &self.listdir)
            .env("NORA_ADBLOCK_MODULE_PROP", self.moddir.join("module.prop"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return Out::fail(),
        };
        let mut child_stdin = child.stdin.take();
        let stdin_data: Vec<u8> = stdin.map(|s| s.to_vec()).unwrap_or_default();
        let t_in = std::thread::spawn(move || {
            if let Some(mut si) = child_stdin.take() {
                let _ = si.write_all(&stdin_data);
            }
        });
        let mut so = child.stdout.take();
        let t_out = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut s) = so.take() {
                let _ = s.read_to_end(&mut b);
            }
            b
        });
        let mut se = child.stderr.take();
        let t_err = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(mut s) = se.take() {
                let _ = s.read_to_end(&mut b);
            }
            b
        });
        // r209: iptables 系无显式超时默认 12s (与 ipt.rs
        // CMD_TIMEOUT 同口径)。旧版 None=无限等, -S 全表
        // dump/-C 撞大表可挂死并占 gate 槽拖 apply;
        // restore 显式 30/90s 不受影响。
        let timeout = timeout.or_else(|| {
            if crate::ipt::is_ipt_bin(prog) {
                Some(Duration::from_secs(12))
            } else {
                None
            }
        });
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut timed_out = false;
        let rc = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code().unwrap_or(1),
                Ok(None) => {
                    if WORKER_SIG.load(Ordering::SeqCst) != 0 {
                        let _ = child.kill();
                    } else if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            timed_out = true;
                            let _ = child.kill();
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break 1,
            }
        };
        let _ = t_in.join();
        let stdout = String::from_utf8_lossy(&t_out.join().unwrap_or_default()).into_owned();
        let stderr = String::from_utf8_lossy(&t_err.join().unwrap_or_default()).into_owned();
        Out { rc: if timed_out { 124 } else { rc }, stdout, stderr }
    }
    /// iptables/ip6tables 快捷：-w 5 -t <table> 前缀同 shell。
    fn ipt(&self, bin: &str, table: &str, args: &[&str]) -> Out {
        let mut a: Vec<&str> = vec!["-w", "5", "-t", table];
        a.extend_from_slice(args);
        self.run(bin, &a)
    }
    fn ipt_w(&self, bin: &str, wait: &str, table: &str, args: &[&str]) -> Out {
        let mut a: Vec<&str> = vec!["-w", wait, "-t", table];
        a.extend_from_slice(args);
        self.run(bin, &a)
    }
}

fn is_exec(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

// ================= config =================

impl Ctx {
    /// cfg_get：$DATA/config 优先（重复键末行胜、显式空值不退默认），
    /// 缺键退 $MODDIR/data/config 默认表；键/值剥空格/tab/CR。
    fn cfg_raw(&self, key: &str) -> Option<String> {
        let user = self.d("config");
        let def = self.moddir.join("data/config");
        let same = user == def
            || (user.exists()
                && def.exists()
                && std::fs::canonicalize(&user).ok() == std::fs::canonicalize(&def).ok());
        let mut files = vec![user];
        if !same {
            files.push(def);
        }
        for f in files {
            let mut found: Option<String> = None;
            for line in read_lossy(&f).lines() {
                let l = line.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
                if let Some(eq) = l.find('=') {
                    let k = l[..eq].trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
                    if k == key {
                        found = Some(
                            l[eq + 1..]
                                .trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
                                .to_string(),
                        );
                    }
                }
            }
            if found.is_some() {
                return found;
            }
        }
        None
    }
    fn cfg_or(&self, key: &str, def: &str) -> String {
        match self.cfg_raw(key) {
            Some(v) if !v.is_empty() => v,
            _ => def.to_string(),
        }
    }
    /// cfg_set：config.lock（holder="pid epoch token"，stale 只认 holder
    /// 已死、等约 10s）+ 删旧行追加新行 + 原子 mv + 清面板/ipblk 缓存。
    #[allow(dead_code)] // mode_set 内部用；面板/hot 有各自 cfg 写路径
    fn cfg_set(&self, key: &str, val: &str) -> bool {
        let lock = self.d("config.lock");
        let tok = token();
        let mut acquired = false;
        let mut empty = 0;
        for _ in 0..100 {
            if std::fs::create_dir(&lock).is_ok() {
                write_text(&lock.join("holder"), &format!("{} {} {}\n", std::process::id(), now_epoch(), tok));
                acquired = true;
                break;
            }
            let holder = read_lossy(&lock.join("holder"));
            let hpid: i32 = holder.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if hpid <= 0 {
                empty += 1;
                if empty >= 5 {
                    if read_lossy(&lock.join("holder")) == holder {
                        let stale = self.d(&format!("config.lock.stale.{}", std::process::id()));
                        if std::fs::rename(&lock, &stale).is_ok() {
                            let _ = std::fs::remove_dir_all(&stale);
                        }
                    }
                    empty = 0;
                }
            } else {
                empty = 0;
                if !pid_alive(hpid) && read_lossy(&lock.join("holder")) == holder {
                    let stale = self.d(&format!("config.lock.stale.{}", std::process::id()));
                    if std::fs::rename(&lock, &stale).is_ok() {
                        let _ = std::fs::remove_dir_all(&stale);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !acquired {
            return false;
        }
        let cfg = self.d("config");
        let mut out = String::new();
        for line in read_lossy(&cfg).lines() {
            let t = line.trim_start_matches(|c| c == ' ' || c == '\t');
            let is_key = t
                .strip_prefix(key)
                .map(|rest| {
                    let r = rest.trim_start_matches(|c| c == ' ' || c == '\t');
                    r.starts_with('=')
                })
                .unwrap_or(false);
            if !is_key {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str(&format!("{key}={val}\n"));
        let ok = crate::util::write_file_atomic(&cfg, out.as_bytes()).is_ok();
        if read_lossy(&lock.join("holder")).trim_end().ends_with(&tok) {
            let _ = std::fs::remove_dir_all(&lock);
        }
        for c in [".panel_core.cache", ".panel_tools.cache", ".ipblk_status.cache", ".ipblk_status.cache.ts"] {
            let _ = std::fs::remove_file(self.d(c));
        }
        ok
    }
    /// 总开关精确判定：缺键/空=开，显式值只有恰好 "1" 才开。
    pub fn master_enabled(&self) -> bool {
        self.cfg_or("ENABLED", "1") == "1"
    }
    pub fn mode(&self) -> i32 {
        match self.cfg_or("IPBLK_MODE", "1").as_str() {
            "0" => 0,
            "2" => 2,
            _ => 1,
        }
    }
    fn enabled2(&self) -> bool {
        self.mode() == 2
    }
    /// ipblk_mode_set：四键同步（IPBLK_MODE 事实来源 + 派生键）。
    #[allow(dead_code)] // ipblk_mode_set 等价 API，档位写路径在 panel/hot
    pub fn mode_set(&self, m: i32) {
        let m = if (0..=2).contains(&m) { m } else { 1 };
        self.cfg_set("IPBLK_MODE", &m.to_string());
        self.cfg_set("QUIC_MODE", &m.to_string());
        match m {
            0 => {
                self.cfg_set("QUIC_FILTER", "0");
                self.cfg_set("IPBLOCK_ENABLE", "0");
            }
            1 => {
                self.cfg_set("QUIC_FILTER", "1");
                self.cfg_set("IPBLOCK_ENABLE", "0");
            }
            _ => {
                self.cfg_set("QUIC_FILTER", "1");
                self.cfg_set("IPBLOCK_ENABLE", "1");
            }
        }
    }
    fn maintain_active(&self) -> bool {
        let at = parse_i64(&read_lossy(&self.d(".maintain-stop")));
        if at <= 0 {
            return false;
        }
        let age = now_epoch() - at;
        (0..180).contains(&age)
    }
}

// ================= 日志 / 校验 / pid =================

impl Ctx {
    fn log(&self, msg: &str) {
        if !self.data.is_dir() {
            return;
        }
        let p = self.d("ipblk.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
            let _ = writeln!(f, "{} {}", now_stamp(), msg);
        }
        if std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0) > 32768 {
            let text = read_lossy(&p);
            let lines: Vec<&str> = text.lines().collect();
            let keep = if lines.len() > 200 { &lines[lines.len() - 200..] } else { &lines[..] };
            let mut s = keep.join("\n");
            if !s.is_empty() {
                s.push('\n');
            }
            write_atomic(&p, &s);
        }
    }
}

fn valid_chain(cand: &str, def: &str) -> String {
    if !cand.is_empty()
        && cand.len() <= 28
        && cand.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        cand.to_string()
    } else {
        def.to_string()
    }
}
fn valid_ip(s: &str) -> bool {
    // 与 shell 粗校验同口径：拒绝选项注入/畸形；精确解析再过 IpAddr。
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    if s.contains(':') {
        if s.contains(":::") || s.starts_with(":.") || s.contains(":." ) && !s.rsplit(':').next().map(|t| t.contains('.')).unwrap_or(false) {
            return false;
        }
        return s.parse::<Ipv6Addr>().is_ok();
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    match s.parse::<Ipv4Addr>() {
        Ok(_) => s.split('.').all(|o| o.len() <= 3 && is_digits(o)),
        Err(_) => false,
    }
}
fn pid_is_worker(pid: i32) -> bool {
    if pid <= 0 || !pid_alive(pid) {
        return false;
    }
    let cmd_path = format!("/proc/{pid}/cmdline");
    if Path::new(&cmd_path).exists() {
        let cmd = proc_cmdline_str(pid);
        return cmd.contains("iprev-worker") || cmd.contains("adblock.sh") || cmd.contains("nora-ipblock");
    }
    true
}

impl Ctx {
    fn stop_worker(&self) {
        let pid: i32 = read_lossy(&self.d("ipblk.refresh.pid")).trim().parse().unwrap_or(0);
        if pid > 0 && pid != std::process::id() as i32 && pid_is_worker(pid) {
            unsafe { crate::sys::kill(pid, crate::sys::SIGTERM) };
            for _ in 0..5 {
                if !pid_alive(pid) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if pid_alive(pid) {
                unsafe { crate::sys::kill(pid, crate::sys::SIGKILL) };
            }
            self.log(&format!("fix54r2: 已停 refresh worker pid={pid}"));
        }
        if pid != std::process::id() as i32 {
            let _ = std::fs::remove_file(self.d("ipblk.refresh.pid"));
            let _ = std::fs::remove_dir_all(self.d("ipblk.refresh.lock"));
        }
    }
    /// 建表器位置：$MODDIR/nora-ipblock > bin/nora-ipblock-{arm64,amd64}。
    fn builder_bin(&self) -> Option<PathBuf> {
        let top = self.moddir.join("nora-ipblock");
        if is_exec(&top) {
            return Some(top);
        }
        for c in ["bin/nora-ipblock-arm64", "bin/nora-ipblock-amd64"] {
            let p = self.moddir.join(c);
            if is_exec(&p) {
                return Some(p);
            }
        }
        None
    }
    /// 跑一次建表器（--restore/--flush/--status 等）：预算/并发钳制 +
    /// 外层 timeout 预算+30s，输出透出并落 ipblk.log。
    fn builder(&self, arg: &str) -> (i32, String) {
        let Some(bin) = self.builder_bin() else {
            return (1, "error: nora-ipblock missing".to_string());
        };
        let mut budget: i64 = self.cfg_or("IPBLOCK_BUDGET_S", "20").parse().unwrap_or(20);
        budget = budget.clamp(5, 3600);
        let mut conc: i64 = self.cfg_or("IPBLOCK_CONCURRENCY", "16").parse().unwrap_or(16);
        conc = conc.clamp(1, 128);
        let data_s = self.data.to_string_lossy().into_owned();
        let out = self.run_env(
            &bin.to_string_lossy(),
            &["-data", &data_s, arg],
            None,
            &[
                ("IPBLOCK_BUDGET_S", &budget.to_string()),
                ("IPBLOCK_CONCURRENCY", &conc.to_string()),
            ],
            Some(Duration::from_secs((budget + 30) as u64)),
        );
        let text = format!("{}{}", out.stdout, out.stderr);
        let text = text.trim_end_matches('\n').to_string();
        self.log(&format!("builder {arg} rc={} {text}", out.rc));
        (out.rc, text)
    }
    fn list_path(&self) -> PathBuf {
        self.d("ipblock.list")
    }
    fn list_ready(&self) -> bool {
        self.list_path().is_file()
    }
    fn build_field(&self, key: &str) -> String {
        kv_get_file(&self.d("ipblock.state"), key)
    }
}

// ================= 按应用 uid 规则（r60） =================

fn app_chain(fam: i32) -> &'static str {
    if fam == 6 { "NORA_APP_UID6" } else { "NORA_APP_UID" }
}
fn ipt_bin(fam: i32) -> &'static str {
    if fam == 6 { "ip6tables" } else { "iptables" }
}

impl Ctx {
    /// 有效规则：uid 升序、同 uid 末行胜、uid<10000 与畸形行不认。
    fn app_rules_effective(&self) -> Vec<(i64, String)> {
        let mut m: BTreeMap<i64, String> = BTreeMap::new();
        for line in read_lossy(&self.d("app_rules.tsv")).lines() {
            let f: Vec<&str> = line.split(|c| c == ' ' || c == '\t').filter(|s| !s.is_empty()).collect();
            if f.len() < 3 || f[0].starts_with('#') {
                continue;
            }
            let mode = f[2].trim_end_matches('\r');
            if !is_digits(f[1]) || f[1].len() > 9 {
                continue;
            }
            let uid: i64 = f[1].parse().unwrap_or(0);
            if uid < 10000 || (mode != "allow" && mode != "block") {
                continue;
            }
            m.insert(uid, mode.to_string());
        }
        m.into_iter().collect()
    }
    fn app_sig(&self) -> String {
        let eff = self.app_rules_effective();
        let mut s = String::new();
        for (uid, mode) in &eff {
            s.push_str(&format!("{uid} {mode}\n"));
        }
        if eff.is_empty() {
            s.push('\n');
        }
        cksum_bytes(s.as_bytes())
    }
    fn app_off(&self) {
        for fam in [4, 6] {
            if self.has(ipt_bin(fam)) {
                self.ipt_drop(ipt_bin(fam), app_chain(fam));
            }
        }
        let _ = std::fs::remove_file(self.d(".ipblk.appstate"));
    }
    /// 专用 uid 链与 app_rules.tsv 对齐；签名没变且跳转在位零重建；
    /// 硬失败删 appstate 并返回 false（下轮重试），二进制缺失软失败。
    pub fn app_sync(&self) -> bool {
        if !self.master_enabled() {
            self.app_off();
            return true;
        }
        let eff = self.app_rules_effective();
        let mut sig_src = String::new();
        for (uid, mode) in &eff {
            sig_src.push_str(&format!("{uid} {mode}\n"));
        }
        if eff.is_empty() {
            sig_src.push('\n');
        }
        let sig = cksum_bytes(sig_src.as_bytes());
        let mut avail = String::new();
        for fam in [4, 6] {
            if self.has(ipt_bin(fam)) {
                avail.push_str(&fam.to_string());
            }
        }
        let state = format!("{sig}|{avail}");
        let prev = read_lossy(&self.d(".ipblk.appstate")).lines().next().unwrap_or("").trim().to_string();
        if state == prev {
            if !self.ipt_lock_ok() {
                return true;
            }
            let mut ok = true;
            for fam in [4, 6] {
                let bin = ipt_bin(fam);
                if !self.has(bin) {
                    continue;
                }
                let jump = self.ipt(bin, "filter", &["-C", "OUTPUT", "-j", app_chain(fam)]).ok();
                if (!eff.is_empty() && !jump) || (eff.is_empty() && jump) {
                    ok = false;
                }
            }
            if ok {
                return true;
            }
        }
        if !self.ipt_lock_ok() {
            return false;
        }
        let mut fail = String::new();
        let mut hard = false;
        for fam in [4, 6] {
            let bin = ipt_bin(fam);
            let ch = app_chain(fam);
            if !self.has(bin) {
                if !eff.is_empty() {
                    fail.push_str(&format!(" {bin}缺失"));
                }
                continue;
            }
            if eff.is_empty() {
                self.ipt_drop(bin, ch);
                continue;
            }
            self.ipt(bin, "filter", &["-N", ch]);
            self.ipt(bin, "filter", &["-F", ch]);
            for (uid, mode) in &eff {
                let uid_s = uid.to_string();
                let r = if mode == "allow" {
                    self.ipt(bin, "filter", &["-A", ch, "-m", "owner", "--uid-owner", &uid_s, "-j", "RETURN"])
                } else if fam == 6 {
                    self.ipt(bin, "filter", &["-A", ch, "-m", "owner", "--uid-owner", &uid_s, "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"])
                } else {
                    self.ipt(bin, "filter", &["-A", ch, "-m", "owner", "--uid-owner", &uid_s, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"])
                };
                if !r.ok() {
                    fail.push_str(&format!(" {bin}:uid{uid}"));
                    hard = true;
                }
            }
            self.ipt_clean_jumps(bin, ch);
            if !self.ipt(bin, "filter", &["-I", "OUTPUT", "1", "-j", ch]).ok() {
                fail.push_str(&format!(" {bin}:jump"));
                hard = true;
            }
            let live = self
                .ipt(bin, "filter", &["-S", ch])
                .stdout
                .lines()
                .filter(|l| l.starts_with(&format!("-A {ch} ")))
                .count();
            if live != eff.len() {
                fail.push_str(&format!(" {bin}:{live}/{}", eff.len()));
                hard = true;
            }
        }
        let na = eff.iter().filter(|(_, m)| m == "allow").count();
        let nb = eff.iter().filter(|(_, m)| m == "block").count();
        if hard {
            let _ = std::fs::remove_file(self.d(".ipblk.appstate"));
        } else {
            write_text(&self.d(".ipblk.appstate"), &format!("{state}\n"));
        }
        let prev_sig = prev.split('|').next().unwrap_or("");
        if prev_sig != sig {
            self.log(&format!(
                "按应用 uid 链已对齐 allow={na} block={nb}{}",
                if fail.is_empty() { String::new() } else { format!(" 失败:{fail}") }
            ));
            if self.quicguard_get("guard") == "1" || self.quicguard_get("doq") == "1" {
                self.quic_guard(false);
            }
        } else if !fail.is_empty() {
            self.log(&format!("按应用 uid 链重建仍有失败:{fail}（下轮重试）"));
        }
        !hard
    }
}

// ================= 链名 / scope / 上限 =================

impl Ctx {
    fn ichain(&self, fam: i32) -> String {
        if fam == 6 {
            valid_chain(&self.cfg_or("IPBLK_CHAIN6", "NORA_AD_IP6"), "NORA_AD_IP6")
        } else {
            valid_chain(&self.cfg_or("IPBLK_CHAIN4", "NORA_AD_IP"), "NORA_AD_IP")
        }
    }
    /// r202 IP 上限按后端分档 (每族): 旧统一 8192 把清单
    /// 51927 条截掉 68% (诊断0112 cap_dropped=35543)。
    /// kernel/ipset/nft 是哈希集合 O(1) -> 65536; xkernel
    /// 二级分桶后每包扫描有界 -> 32768; iptables 分桶
    /// restore 灌装慢 -> 16384。IPBLK_MAX=0 或旧默认 8192
    /// = 自动分档; 用户改过的值/面板 maxovr 优先 (钳 131072)。
    fn max(&self) -> i64 {
        let ovr: i64 = read_lossy(&self.d("ipblk.maxovr"))
            .lines()
            .next()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if ovr > 0 {
            return ovr.min(131072);
        }
        let cfgv: i64 = self.cfg_or("IPBLK_MAX", "0").parse().unwrap_or(0);
        if cfgv > 0 && cfgv != 8192 {
            return cfgv.min(131072);
        }
        match self.backend_cached().as_str() {
            "kernel" | "ipset" | "nft" | "xkernel" => 65536,
            _ => 16384,
        }
    }
    fn ipset_bin(&self) -> Option<PathBuf> {
        let top = self.moddir.join("ipset");
        if is_exec(&top) {
            return Some(top);
        }
        // uname -m 口径：arm64/aarch64 与 x86_64/amd64 两档内置
        let arch = self.run("uname", &["-m"]).stdout.trim().to_string();
        let cand = match arch.as_str() {
            "aarch64" | "arm64" => Some("bin/ipset-arm64"),
            "x86_64" | "amd64" => Some("bin/ipset-amd64"),
            _ => None,
        };
        if let Some(c) = cand {
            let p = self.moddir.join(c);
            if is_exec(&p) {
                return Some(p);
            }
        }
        for p in ["/system/bin/ipset", "/system/xbin/ipset", "/usr/sbin/ipset", "/sbin/ipset", "/usr/bin/ipset"] {
            let pb = PathBuf::from(p);
            if is_exec(&pb) {
                return Some(pb);
            }
        }
        None
    }
    fn ipset(&self, args: &[&str]) -> Out {
        match self.ipset_bin() {
            Some(b) => self.run(&b.to_string_lossy(), args),
            None => Out::fail(),
        }
    }
    fn ipset_stdin(&self, args: &[&str], stdin: &[u8]) -> Out {
        match self.ipset_bin() {
            Some(b) => self.run_stdin(&b.to_string_lossy(), args, stdin),
            None => Out::fail(),
        }
    }
}

// ================= 后端探测与缓存 =================

impl Ctx {
    fn module_code(&self) -> String {
        kv_get_file(&self.moddir.join("module.prop"), "versionCode")
    }
    /// 只读缓存：ipset/nft/iptables/none/unknown（版本/字段不符作废）。
    fn backend_cached(&self) -> String {
        let kv = kv_map_file(&self.d("ipblk.backend"));
        if kv.get("cache_ver").map(|s| s.as_str()) != Some(BACKEND_CACHE_VER) {
            return "unknown".into();
        }
        let mc = kv.get("module_code").cloned().unwrap_or_default();
        if mc.is_empty() || mc != self.module_code() {
            return "unknown".into();
        }
        if !kv.contains_key("probe_ipset") || !kv.contains_key("probe_nft") {
            return "unknown".into();
        }
        match kv.get("backend").map(|s| s.as_str()) {
            Some(b @ ("kernel" | "xkernel" | "ipset" | "nft" | "iptables" | "none")) => b.to_string(),
            _ => "unknown".into(),
        }
    }
    fn probe_why(&self, which: &str) -> String {
        kv_get_file(&self.d("ipblk.backend"), &format!("why_{which}"))
    }
    /// r155 后端缓存 v5：backend=生效后端（ipset/nft/iptables/
    /// none，面板/status 直接读它）。fallback_backend 保留同值
    /// 兼容旧读者；eBPF 相关字段（probe_ebpf 等）已删。
    fn backend_cache_put(&self, bk: &str, p4: &str, p6: &str, ps: &str, pn: &str, ws: &str, wn: &str, wi: &str, pk: &str, wk: &str, px: &str, wx: &str) {
        let clean = |s: &str| s.replace(['\r', '\n'], "");
        let body = format!(
            "cache_ver={BACKEND_CACHE_VER}\nmodule_code={}\nbackend={bk}\nfallback_backend={bk}\nprobe4={p4}\nprobe6={p6}\nprobe_kernel={pk}\nprobe_xkernel={}\nprobe_ipset={ps}\nprobe_nft={pn}\nprobe_iptables={p4}\nwhy_kernel={}\nwhy_xkernel={}\nwhy_ipset={}\nwhy_nft={}\nwhy_iptables={}\nipt6={}\nprobed_at={}\nprobed_epoch={}\n",
            self.module_code(),
            px,
            clean(wk),
            clean(wx),
            clean(ws),
            clean(wn),
            clean(wi),
            if p6 == "ok" { 1 } else { 0 },
            now_stamp(),
            now_epoch()
        );
        write_atomic(&self.d("ipblk.backend"), &body);
    }
    fn fallback_cached(&self) -> String {
        // 与 backend_cached 同口径（fallback_backend 字段只作兼容保留）
        self.backend_cached()
    }
    /// r185 自研内核直写探测: netlink 真建集合 + -m set 规则真挂。
    /// 不依赖 ipset 二进制, 临时root 只要内核开了 ip_set 就能用;
    /// vivo 内核没开 -> 如实 fail, 回退 iptables 分桶。
    fn probe_kernel(&self) -> String {
        if !self.has("iptables") {
            return "fail:没有 iptables 挂 -m set 规则".into();
        }
        // r203: 先拆引用探测集的残留链, 否则探测集被引用
        // 拆不掉, 旧参数集 create 撞 EINVAL 误判直写不可用。
        self.ipt("iptables", "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "NORA_QP_SETCH"]);
        self.ipt("iptables", "filter", &["-F", "NORA_QP_SETCH"]);
        self.ipt("iptables", "filter", &["-X", "NORA_QP_SETCH"]);
        crate::kdirect::destroy_probe();
        if let Err(e) = crate::kdirect::probe() {
            return format!("fail:{e}");
        }
        // 集合能建还要 -m set 能挂 (xt_set 缺失时集合白建)
        let (ps, pc) = ("NORA_QP_KSET", "NORA_QP_SETCH");
        if let Err(e) = crate::kdirect::apply_fam(4, ps, &["127.0.0.1/32".to_string()]) {
            crate::kdirect::destroy_probe();
            return format!("fail:内核直写灌装失败（{e}）");
        }
        self.ipt("iptables", "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", pc]);
        self.ipt("iptables", "filter", &["-F", pc]);
        self.ipt("iptables", "filter", &["-X", pc]);
        let mut ok = false;
        let mut why = String::new();
        if self.ipt("iptables", "filter", &["-N", pc]).ok() {
            let e = self.ipt("iptables", "filter", &["-A", pc, "-m", "set", "--match-set", ps, "dst", "-j", "DROP"]);
            if e.ok() {
                ok = true;
            } else {
                why = format!("-m set 规则被内核拒（{}）", e.first_line());
            }
        } else {
            why = "探测链建不起来".into();
        }
        self.ipt("iptables", "filter", &["-F", pc]);
        self.ipt("iptables", "filter", &["-X", pc]);
        crate::kdirect::destroy_probe();
        if ok { "ok".into() } else { format!("fail:{why}") }
    }
    /// r194: filter 表可读性 (iptables -S OUTPUT 有 policy 行)。
    /// abort 时 stderr 空 rc!=0。不可读先 raw 摘自家 KDX 链
    /// 恢复, 仍不可读回 false, 上层降级/退避不硬灌。
    fn filter_readable(&self, fam: i32) -> bool {
        let bin = ipt_bin(fam);
        if !self.has(bin) { return true; }
        let r = self.ipt(bin, "filter", &["-S", "OUTPUT"]);
        if r.ok() && r.stdout.contains("OUTPUT") { return true; }
        self.log(&format!("filter v{fam} 表不可读 (rc={} {}), raw 摘自家直写链恢复", r.rc, r.first_line()));
        match crate::xdirect::clear_force(fam) {
            Ok(()) => {
                let r2 = self.ipt(bin, "filter", &["-S", "OUTPUT"]);
                let ok = r2.ok() && r2.stdout.contains("OUTPUT");
                self.log(&format!("filter v{fam} 恢复后可读={ok}"));
                ok
            }
            Err(e) => { self.log(&format!("filter v{fam} raw 恢复失败: {e}")); false }
        }
    }
    fn probe_xkernel(&self) -> String {
        // r194: 探针须含 filter 可读验证。旧版只测 netlink
        // 直写, probe ok 假阳性, 灌完 filter abort 才发现。
        if !self.filter_readable(4) {
            return "fail:filter 表不可读（iptables abort），规则直写禁用本轮".into();
        }
        match crate::xdirect::probe() {
            Ok(()) => {
                if self.filter_readable(4) { "ok".into() }
                else { "fail:规则直写探针后 filter 表 abort，已回滚摘链".into() }
            }
            Err(e) => format!("fail:{e}"),
        }
    }
    fn probe_ipset(&self) -> String {
        if self.ipset_bin().is_none() {
            return "fail:ipset 命令缺失".into();
        }
        if !self.has("iptables") {
            return "fail:有 ipset 但没有 iptables 挂 -m set 规则".into();
        }
        let (ps, pc) = ("NORA_QP_SET", "NORA_QP_SETCH");
        self.ipset(&["destroy", ps]);
        let e = self.ipset(&["create", ps, "hash:net", "family", "inet", "maxelem", "1024"]);
        if !e.ok() {
            return format!("fail:ipset 建集合被拒（{}）", e.first_line());
        }
        self.ipset(&["add", ps, "127.0.0.1/32"]);
        self.ipt("iptables", "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", pc]);
        self.ipt("iptables", "filter", &["-F", pc]);
        self.ipt("iptables", "filter", &["-X", pc]);
        let mut ok = false;
        let mut why = String::new();
        if self.ipt("iptables", "filter", &["-N", pc]).ok() {
            let e = self.ipt("iptables", "filter", &["-A", pc, "-m", "set", "--match-set", ps, "dst", "-j", "DROP"]);
            if e.ok() {
                if self.ipt("iptables", "filter", &["-I", "OUTPUT", "1", "-p", "udp", "--dport", "443", "-j", pc]).ok() {
                    ok = self
                        .ipt("iptables", "filter", &["-S", "OUTPUT"])
                        .stdout
                        .lines()
                        .any(|l| l.trim_end().ends_with(&format!("-j {pc}")));
                    self.ipt("iptables", "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", pc]);
                } else {
                    why = "OUTPUT 跳转挂不上".into();
                }
            } else {
                why = format!("-m set 规则被内核拒（{}）", e.first_line());
            }
        } else {
            why = "探测链建不起来".into();
        }
        self.ipt("iptables", "filter", &["-F", pc]);
        self.ipt("iptables", "filter", &["-X", pc]);
        self.ipset(&["destroy", ps]);
        if ok { "ok".into() } else { format!("fail:{why}") }
    }
    fn probe_nft(&self) -> String {
        if !self.has("nft") {
            return "fail:nft 命令缺失".into();
        }
        let pt = "nora_qp_probe";
        self.run("nft", &["delete", "table", "inet", pt]);
        let e = self.run("nft", &["add", "table", "inet", pt]);
        if !e.ok() {
            return format!("fail:nft 建表被拒（{}）", e.first_line());
        }
        let mut ok = false;
        let mut why = String::new();
        if self.run("nft", &["add", "set", "inet", pt, "qp4", "{ type ipv4_addr; flags interval; }"]).ok()
            && self.run("nft", &["add", "element", "inet", pt, "qp4", "{ 127.0.0.1 }"]).ok()
            && self
                .run("nft", &["add", "chain", "inet", pt, "output", "{ type filter hook output priority -10; policy accept; }"])
                .ok()
        {
            let e = self.run("nft", &["add", "rule", "inet", pt, "output", "meta", "skuid", "0", "accept"]);
            if e.ok()
                && self
                    .run("nft", &["add", "rule", "inet", pt, "output", "udp", "dport", "443", "ip", "daddr", "@qp4", "counter", "drop"])
                    .ok()
            {
                ok = self.run("nft", &["list", "chain", "inet", pt, "output"]).stdout.contains("@qp4");
                if !ok {
                    why = "nft 规则挂上但读不回来".into();
                }
            } else {
                why = format!("nft 规则被拒（{}）", e.first_line());
            }
        } else {
            why = "nft 集合/链建不起来（内核可能没开 nf_tables）".into();
        }
        self.run("nft", &["delete", "table", "inet", pt]);
        if ok { "ok".into() } else { format!("fail:{why}") }
    }
    fn probe_ipt(&self) -> bool {
        if !self.has("iptables") {
            return false;
        }
        let p = "NORA_QP_IPT4";
        self.ipt("iptables", "filter", &["-D", "OUTPUT", "-j", p]);
        self.ipt("iptables", "filter", &["-F", p]);
        self.ipt("iptables", "filter", &["-X", p]);
        if !self.ipt("iptables", "filter", &["-N", p]).ok() {
            return false;
        }
        let mut ok = false;
        if self.ipt("iptables", "filter", &["-A", p, "-d", "127.0.0.1/32", "-j", "DROP"]).ok()
            && self.ipt("iptables", "filter", &["-I", "OUTPUT", "1", "-j", p]).ok()
        {
            ok = self
                .ipt("iptables", "filter", &["-S", "OUTPUT"])
                .stdout
                .lines()
                .any(|l| l.trim_end().ends_with(&format!("-j {p}")));
            self.ipt("iptables", "filter", &["-D", "OUTPUT", "-j", p]);
        }
        self.ipt("iptables", "filter", &["-F", p]);
        self.ipt("iptables", "filter", &["-X", p]);
        ok
    }
    fn probe_ipt6(&self) -> bool {
        if !self.has("ip6tables") {
            return false;
        }
        let p = "NORA_QP_IPT6";
        self.ipt("ip6tables", "filter", &["-D", "OUTPUT", "-j", p]);
        self.ipt("ip6tables", "filter", &["-F", p]);
        self.ipt("ip6tables", "filter", &["-X", p]);
        if !self.ipt("ip6tables", "filter", &["-N", p]).ok() {
            return false;
        }
        let ok = self.ipt("ip6tables", "filter", &["-A", p, "-d", "::1/128", "-j", "DROP"]).ok();
        self.ipt("ip6tables", "filter", &["-F", p]);
        self.ipt("ip6tables", "filter", &["-X", p]);
        ok
    }
    /// 后端选择（r155）：ipset > nft > iptables > none 三路探测
    /// （缓存命中、非 ipset 7 天重探）。eBPF 后端已取消。
    fn backend(&self) -> String {
        if !self.master_enabled() {
            return self.backend_cached();
        }
        self.fallback_backend()
    }
    fn fallback_backend(&self) -> String {
        if std::env::var("IPBLK_REPROBE").unwrap_or_default() != "1" {
            let bc = self.fallback_cached();
            // r178: 旧缓存 none + 二进制在 -> 直接 iptables,
            // 不等300s、不拆链 (none拆链是applied归零主因)
            if bc == "none" && (self.has("iptables") || self.has("ip6tables")) {
                return "iptables".to_string();
            }
            if bc != "unknown" {
                if bc != "ipset" && bc != "kernel" && bc != "xkernel" {
                    // r176: none 多为锁风暴期探测误判, 只缓存300s
                    // (旧版7天, vivo backend在none/iptables间跳);
                    // iptables/nft 稳定后端仍7天。
                    let ttl = if bc == "none" { 300 } else { 604800 };
                    let pe = parse_i64(&kv_get_file(&self.d("ipblk.backend"), "probed_epoch"));
                    if pe <= 0 || now_epoch() - pe < ttl {
                        return bc;
                    }
                } else {
                    return bc;
                }
            }
        }
        // r205 自研集合优先: 先探自研规则树, 成了就用它,
        // 不依赖 ip_set 内核模块/别人 .ko; kernel/ipset 只在
        // 自研失败时才探作回退。没真探记 skip 不冒充 ok。
        let rx = self.probe_xkernel();
        let rk = if rx == "ok" { "skip".to_string() } else { self.probe_kernel() };
        let rs = if rx == "ok" || rk == "ok" { "skip".to_string() } else { self.probe_ipset() };
        let rn = self.probe_nft();
        let (p4, wi) = if self.probe_ipt() {
            ("ok", String::new())
        } else if self.has("iptables") {
            ("fail", "能执行 iptables 但建链/挂跳转被内核拒".to_string())
        } else {
            ("fail", "iptables 命令缺失".to_string())
        };
        let p6 = if self.probe_ipt6() { "ok" } else { "fail" };
        let ws = rs.strip_prefix("fail:").unwrap_or("").to_string();
        let wn = rn.strip_prefix("fail:").unwrap_or("").to_string();
        // 优先级: 自研直写 > ipset > iptables > NFQUEUE(守护兜底);
        // nft 不在清单内, 降到 iptables 之后仅作最后 IP 后端
        let bk = if rx == "ok" {
            "xkernel"
        } else if rk == "ok" {
            "kernel"
        } else if rs == "ok" {
            "ipset"
        } else if p4 == "ok" || p6 == "ok" || self.has("iptables") || self.has("ip6tables") {
            // r177: 二进制在就永不判 none。锁风暴期 probe 建链
            // 撞锁失败被误判 none 缓存, IP 层整段跳过 applied=0;
            // 真不可用时 fill 会如实报错, 不靠 probe 提前放弃。
            "iptables"
        } else if rn == "ok" {
            "nft"
        } else {
            "none"
        };
        let wk = rk.strip_prefix("fail:").unwrap_or("").to_string();
        let wx = rx.strip_prefix("fail:").unwrap_or("").to_string();
        let px = rx.split(':').next().unwrap_or("fail");
        let pk = rk.split(':').next().unwrap_or("fail");
        let ps = rs.split(':').next().unwrap_or("fail");
        let pn = rn.split(':').next().unwrap_or("fail");
        self.backend_cache_put(bk, p4, p6, ps, pn, &ws, &wn, &wi, pk, &wk, px, &wx);
        bk.to_string()
    }
    fn ipt6_cached(&self) -> bool {
        read_lossy(&self.d("ipblk.backend")).lines().any(|l| l.starts_with("ipt6=1"))
    }
    fn ipt6_ok(&self) -> bool {
        if read_lossy(&self.d("ipblk.backend")).lines().any(|l| l.starts_with("ipt6=")) {
            return self.ipt6_cached();
        }
        self.backend();
        self.ipt6_cached()
    }
    fn backend_why(&self, which: &str) -> String {
        let w = self.probe_why(which);
        if w.is_empty() { "-".into() } else { w }
    }
    fn backend_all_why(&self) -> String {
        format!(
            "内核直写：{}；规则直写：{}；ipset：{}；nft：{}；iptables：{}",
            self.backend_why("kernel"),
            self.backend_why("xkernel"),
            self.backend_why("ipset"),
            self.backend_why("nft"),
            self.backend_why("iptables")
        )
    }
    fn backend_label(&self, bk: &str) -> String {
        match bk {
            "unknown" => "未探测（下轮 sync/apply 时探测）".into(),
            "kernel" => "自研内核直写（netlink hash:net）".into(),
            "xkernel" => "自研集合（内核规则树）".into(),
            "ipset" => "ipset 集合（hash:net，内置）".into(),
            "nft" => "nftables 命名集合".into(),
            "iptables" => {
                if self.ipt6_cached() {
                    "iptables 分桶链（v4 + v6）".into()
                } else {
                    "iptables 分桶链（只有 v4，没有可用 ip6tables）".into()
                }
            }
            "none" => "无可用后端（IP 层降级，守护 QUIC 解析兜底）".into(),
            _ => "不可用".into(),
        }
    }
}

// ================= iptables 链基础操作 =================

fn bucket_pat(entry: &str) -> (String, char) {
    let (base, gen) = if let Some(b) = entry.strip_suffix("_t") {
        (b, 't')
    } else if let Some(b) = entry.strip_suffix("_n") {
        (b, 'n')
    } else {
        (entry, 'a')
    };
    (base.chars().take(20).collect(), gen)
}
fn is_subchain(chain: &str, entry: &str) -> bool {
    let (p, gen) = bucket_pat(entry);
    let prefix = format!("{p}_{gen}");
    match chain.strip_prefix(&prefix) {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        None => false,
    }
}

impl Ctx {
    fn ipt_subchains(&self, bin: &str, entry: &str) -> Vec<String> {
        self.ipt(bin, "filter", &["-S"])
            .stdout
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                if f.next() == Some("-N") {
                    f.next().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .filter(|c| is_subchain(c, entry))
            .collect()
    }
    fn ipt_clean_jumps(&self, bin: &str, chain: &str) {
        if valid_chain(chain, "") != chain || !self.has(bin) {
            return;
        }
        loop {
            let out = self.ipt(bin, "filter", &["-S", "OUTPUT"]).stdout;
            let mut n = 0usize;
            let mut hit: Option<usize> = None;
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 2 && f[0] == "-A" && f[1] == "OUTPUT" {
                    n += 1;
                    if f.len() >= 4 && f[f.len() - 2] == "-j" && f[f.len() - 1] == chain {
                        hit = Some(n);
                        break;
                    }
                }
            }
            let Some(num) = hit else { break };
            if !self.ipt(bin, "filter", &["-D", "OUTPUT", &num.to_string()]).ok() {
                break;
            }
        }
    }
    fn ipt_drop(&self, bin: &str, entry: &str) {
        if !self.has(bin) {
            return;
        }
        self.ipt_clean_jumps(bin, entry);
        let subs = self.ipt_subchains(bin, entry);
        self.ipt(bin, "filter", &["-F", entry]);
        for c in &subs {
            self.ipt(bin, "filter", &["-F", c]);
        }
        for c in &subs {
            self.ipt(bin, "filter", &["-X", c]);
        }
        self.ipt(bin, "filter", &["-X", entry]);
    }
    fn ipt_active(&self, fam: i32) -> String {
        let bin = ipt_bin(fam);
        if !self.has(bin) {
            return String::new();
        }
        let ch = self.ichain(fam);
        let out = self.ipt(bin, "filter", &["-S", "OUTPUT"]).stdout;
        for cand in [ch.clone(), format!("{ch}_t"), format!("{ch}_n")] {
            if out.lines().any(|l| l.trim_end().ends_with(&format!("-j {cand}"))) {
                return cand;
            }
        }
        String::new()
    }
    fn ipt_count(&self, bin: &str, entry: &str) -> i64 {
        if entry.is_empty() || !self.has(bin) {
            return 0;
        }
        self.ipt(bin, "filter", &["-S"])
            .stdout
            .lines()
            .filter(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                f.len() >= 4
                    && f[0] == "-A"
                    && f[f.len() - 1] == "DROP"
                    && f[f.len() - 2] == "-j"
                    && !l.contains("--uid-owner")
                    && (f[1] == entry || is_subchain(f[1], entry))
            })
            .count() as i64
    }
    /// 内核实况快照 "<entries> <drop_pkts> <active>"，30s 缓存 .ipblk.counts.<fam>。
    fn ipt_live(&self, fam: i32) -> (i64, i64, String) {
        let bin = ipt_bin(fam);
        let ch = self.ichain(fam);
        let cf = self.d(&format!(".ipblk.counts.{fam}"));
        let now = now_epoch();
        if cf.is_file() {
            let text = read_lossy(&cf);
            let f: Vec<&str> = text.split_whitespace().collect();
            if f.len() >= 3 {
                let at = parse_i64(f[0]);
                let age = now - at;
                if (0..30).contains(&age) {
                    return (parse_i64(f[1]), parse_i64(f[2]), f.get(3).unwrap_or(&"").to_string());
                }
            }
        }
        if !self.has(bin) {
            return (0, 0, String::new());
        }
        let out = self.ipt_w(bin, "1", "filter", &["-L", "-v", "-x", "-n"]).stdout;
        let (p, _) = bucket_pat(&ch);
        let prefix = format!("{p}_");
        let mut cur = String::new();
        let mut act = String::new();
        let (mut e, mut d) = (0i64, 0i64);
        let (mut ea, mut da, mut et, mut dt, mut en, mut dn) = (0i64, 0i64, 0i64, 0i64, 0i64, 0i64);
        for line in out.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 && f[0] == "Chain" {
                cur = f[1].to_string();
                continue;
            }
            if cur == "OUTPUT" && f.len() >= 3 && (f[2] == ch || f[2] == format!("{ch}_t") || f[2] == format!("{ch}_n")) {
                if f[2] == ch {
                    act = ch.clone();
                } else if act.is_empty() {
                    act = f[2].to_string();
                }
                continue;
            }
            if f.len() >= 3 && f[2] == "DROP" && !line.contains("owner") {
                let pkts = parse_i64(f[0]);
                if cur.starts_with("NORA_KDX") { ea += 1; da += pkts; continue; }
                if cur == ch || cur == format!("{ch}_t") || cur == format!("{ch}_n") {
                    e += 1;
                    d += pkts;
                } else if let Some(rest) = cur.strip_prefix(&prefix) {
                    let mut chars = rest.chars();
                    if let Some(g) = chars.next() {
                        let tail = chars.as_str();
                        if matches!(g, 'a' | 't' | 'n')
                            && !tail.is_empty()
                            && tail.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        {
                            match g {
                                'a' => { ea += 1; da += pkts; }
                                't' => { et += 1; dt += pkts; }
                                _ => { en += 1; dn += pkts; }
                            }
                        }
                    }
                }
            }
        }
        if act == ch {
            e += ea;
            d += da;
        } else if act == format!("{ch}_t") {
            e += et;
            d += dt;
        } else if act == format!("{ch}_n") {
            e += en;
            d += dn;
        } else {
            e = 0;
            d = 0;
        }
        write_atomic(&cf, &format!("{now} {e} {d} {act}\n"));
        (e, d, act)
    }
    fn live_total(&self) -> i64 {
        if self.backend_cached() == "nft" {
            return parse_i64(&kv_get_file(&self.d("ipblk.apply"), "applied_total"));
        }
        self.ipt_live(4).0 + self.ipt_live(6).0
    }
    fn ipt_jump_items(&self, bin: &str, chain: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for line in self.ipt(bin, "filter", &["-S", "OUTPUT"]).stdout.lines() {
            if !line.trim_end().ends_with(&format!("-j {chain}")) {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let mut proto = "";
            let mut dport = "";
            for i in 0..f.len().saturating_sub(1) {
                if f[i] == "-p" {
                    proto = f[i + 1];
                }
                if f[i] == "--dport" {
                    dport = f[i + 1];
                }
            }
            if !proto.is_empty() && !dport.is_empty() {
                out.push((proto.to_string(), dport.to_string()));
            }
        }
        out
    }
    fn list_total(&self) -> i64 {
        let f = self.list_path();
        let cf = self.d(".ipblk.listtotal");
        if f.is_file() && cf.is_file() && mtime_epoch(&cf) > mtime_epoch(&f) {
            let t = read_lossy(&cf);
            let v = t.trim();
            if is_digits(v) {
                return parse_i64(v);
            }
        }
        let n = if f.is_file() {
            read_lossy(&f).lines().filter(|l| l.starts_with('4') || l.starts_with('6')).count() as i64
        } else {
            0
        };
        if f.is_file() {
            write_atomic(&cf, &format!("{n}\n"));
        }
        n
    }
    fn ipt_total_fam(&self, fam: i32) -> i64 {
        let want = fam.to_string();
        read_lossy(&self.list_path())
            .lines()
            .filter(|l| {
                let mut it = l.splitn(2, '\t');
                it.next() == Some(want.as_str()) && it.next().map(|s| !s.is_empty()).unwrap_or(false)
            })
            .count() as i64
    }
    /// xtables 锁探针（-w 1，进程内缓存 3s，日志 60s 节流）。
    fn ipt_lock_ok(&self) -> bool {
        let up = uptime_s();
        if let Some((at, ok)) = *self.lock_ok_cache.borrow() {
            if up >= at && up - at < 3 {
                return ok;
            }
        }
        let ok = if !self.has("iptables") {
            true
        } else {
            let e = self.ipt_w("iptables", "1", "filter", &["-L", "NORA_AD_443", "-n"]);
            let err = format!("{}{}", e.stdout, e.stderr);
            if err.contains("lock") || err.contains("Lock") || err.contains("Resource temporarily unavailable") {
                let stamp = self.d(".ipt_lock_busy.stamp");
                let last = parse_i64(&read_lossy(&stamp));
                if up as i64 - last >= 60 || (up as i64) < last {
                    write_text(&stamp, &format!("{up}\n"));
                    self.log(&format!("xtables 锁被占（{}），本轮跳过 iptables 收敛，下轮重试", err.trim()));
                }
                false
            } else {
                true
            }
        };
        *self.lock_ok_cache.borrow_mut() = Some((up, ok));
        ok
    }
    fn daemon_up_fast(&self) -> bool {
        let pid: i32 = read_lossy(&self.d("daemon.pid"))
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        pid > 0 && pid_alive(pid) && proc_cmdline_str(pid).contains("nora-adblockd")
    }
    fn daemon_up(&self) -> bool {
        // shell is_running 带节流+全扫兜底；Rust 侧 pidfile+cmdline 已
        // 足够且不 spawn（guard 高频路径同口径，见 r69）。
        if self.daemon_up_fast() {
            return true;
        }
        // pidfile 丢失兜底：扫 /proc 找 nora-adblockd --start
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                    let cmd = proc_cmdline_str(pid);
                    if cmd.contains("nora-adblockd") && (cmd.contains("--start") || cmd.trim_end().ends_with("nora-adblockd")) {
                        return true;
                    }
                }
            }
        }
        false
    }
    fn quicguard_put(&self, guard: i32, note: &str, doq: i32, doq_want: i32) {
        write_text(
            &self.d("ipblk.quicguard"),
            &format!("guard={guard}\ndoq={doq}\ndoq_want={doq_want}\nnote={note}\nupdated={}\n", now_stamp()),
        );
    }
    fn quicguard_get(&self, key: &str) -> String {
        kv_get_file(&self.d("ipblk.quicguard"), key)
    }
}
fn guard_chain(fam: i32) -> &'static str {
    if fam == 6 { "NORA_AD_443_6" } else { "NORA_AD_443" }
}
fn doq_chain(fam: i32) -> &'static str {
    if fam == 6 { "NORA_AD_DOQ6" } else { "NORA_AD_DOQ" }
}

// ================= r154 豁免三认（IP 层口径） =================
// 与 daemon 同一判定（boxproxy 模块）：核心在跑才启用 uid/mark
// 豁免；uid 实时解析（Box 重启/重装换 uid，sync 签名含 proxy
// sig 触发重灌）；mark = 配置 + 安全 TPROXY mark。核心不在时
// 只剩 uid0（系统/root 本就豁免，与旧行为一致）。

#[derive(Clone, Debug, PartialEq)]
pub struct ProxyExempt {
    pub present: bool,
    pub mode: crate::boxproxy::ProxyMode,
    pub uids: Vec<i32>,
    pub marks: Vec<u32>,
    pub evidence: String,
}

impl ProxyExempt {
    pub fn sig(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.present as u8,
            self.mode.word(),
            self.uids.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(","),
            self.marks.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(",")
        )
    }
}

/// IP 层 proxy-mark 豁免行 (分桶/xdirect 头链 restore 共用)。
/// mark 必须带 owner uid0: Box 在 mangle 给 app 包打的 TPROXY
/// mark 不是核心出口, 旧版不分 uid 一律 RETURN, app 包整段
/// 绕过 IP DROP (与 r172 mangle/filter 链同漏, IP 层未跟)。
/// 核心 uid0 出口口径不变; app 包继续走 app owner/DROP 判定。
fn proxy_mark_return_line(chain: &str, m: u32) -> String {
    format!("-A {chain} -m mark --mark {m}/{m} -m owner --uid-owner 0 -j RETURN")
}

/// ipset 头期望行 (-S 打印 mark 为 hex, 与生成侧同口径校验,
/// 防每轮误判 head 不符重建头)。
fn proxy_mark_head_line(chain: &str, m: u32) -> String {
    format!("-A {chain} -m mark --mark 0x{m:x}/0x{m:x} -m owner --uid-owner 0 -j RETURN")
}

/// nft 后端同口径: mark + skuid 0 才 accept。
fn nft_proxy_mark_rule(tab: &str, m: u32) -> String {
    format!("add rule inet {tab} output meta mark & {m} == {m} meta skuid 0 accept")
}

/// ipset 头重建时要删的旧豁免 RETURN 规格 (mark+uid0 新形态、
/// mark 无 uid 旧形态、纯 owner 三种都认; 只删本链 RETURN,
/// app block DROP 不动, app allow RETURN 删后由 app 段重插)。
/// 旧清理只按无 uid 规格删 mark, 新形态删不掉会逐轮堆积、
/// head 永不相等每轮重建——故按 listing 实际形态生成规格。
fn exempt_head_delete_specs(listing: &str, ch: &str) -> Vec<Vec<String>> {
    let mut specs: Vec<Vec<String>> = Vec::new();
    for line in listing.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[0] != "-A" || f[1] != ch || !line.ends_with("-j RETURN") {
            continue;
        }
        let mut mark: Option<&str> = None;
        let mut uid: Option<&str> = None;
        for i in 0..f.len() - 1 {
            if f[i] == "--mark" {
                mark = Some(f[i + 1]);
            }
            if f[i] == "--uid-owner" {
                uid = Some(f[i + 1]);
            }
        }
        let spec: Vec<String> = match (mark, uid) {
            (Some(ms), Some(u)) => vec![
                "-D".into(), ch.into(), "-m".into(), "mark".into(),
                "--mark".into(), ms.into(), "-m".into(), "owner".into(),
                "--uid-owner".into(), u.into(), "-j".into(), "RETURN".into(),
            ],
            (Some(ms), None) => vec![
                "-D".into(), ch.into(), "-m".into(), "mark".into(),
                "--mark".into(), ms.into(), "-j".into(), "RETURN".into(),
            ],
            (None, Some(u)) => vec![
                "-D".into(), ch.into(), "-m".into(), "owner".into(),
                "--uid-owner".into(), u.into(), "-j".into(), "RETURN".into(),
            ],
            (None, None) => continue,
        };
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    }
    specs
}

impl Ctx {
    pub fn proxy_exempt(&self) -> ProxyExempt {
        let (present, _why) = crate::boxproxy::detect_box_proxy_detail();
        let cfg_marks: Vec<u32> = self
            .cfg_or("PROXY_MARKS", "16777216,33554432,50331648")
            .split(',')
            .filter_map(|v| crate::boxproxy::parse_mark_value(v.trim()))
            .collect();
        let info = crate::boxproxy::detect_proxy_mode(present, &cfg_marks);
        if !present {
            return ProxyExempt {
                present: false,
                mode: info.mode,
                uids: vec![0],
                marks: Vec::new(),
                evidence: info.evidence,
            };
        }
        let mut uids: Vec<i32> = vec![0];
        for v in self.cfg_or("PROXY_UIDS", "0").split(',') {
            if let Ok(u) = v.trim().parse::<i32>() {
                if u >= 0 && !uids.contains(&u) {
                    uids.push(u);
                }
            }
        }
        let pkgs: Vec<String> = self
            .cfg_or("PROXY_PACKAGES", "com.boxproxy.box")
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        for u in crate::config::resolve_package_uids(&pkgs) {
            if !uids.contains(&u) {
                uids.push(u);
            }
        }
        uids.sort_unstable();
        ProxyExempt {
            present: true,
            mode: info.mode,
            uids,
            marks: crate::boxproxy::effective_marks(&cfg_marks, &info.tproxy_marks),
            evidence: info.evidence,
        }
    }
}

// ================= gather：清单 → 聚合 CIDR =================

/// 与 builder -gather / shell awk 同口径：严格校验、按聚合前条数截断
/// max、排序去重、只合并完全覆盖的兄弟块（绝不扩大拦截范围）。
/// v6 输出展开式（8 组），与 awk 版一致、iptables restore 可直接吃。
fn gather_cidrs(list_text: &str, fam6: bool, max: usize) -> Vec<String> {
    let bits: u32 = if fam6 { 128 } else { 32 };
    let mut vals: Vec<u128> = Vec::new();
    for line in list_text.lines() {
        // r201: 先全量读入聚合再截断 (旧版聚合前按文件顺序截,
        // 清单升序时高地址段永远进不了表)。sanity 上限防坏文件。
        if vals.len() >= 1_000_000 {
            break;
        }
        let mut it = line.splitn(2, '\t');
        let (f, ip_s) = match (it.next(), it.next()) {
            (Some(f), Some(s)) => (f, s.trim()),
            _ => continue,
        };
        if f != if fam6 { "6" } else { "4" } || ip_s.is_empty() {
            continue;
        }
        let Ok(ip) = ip_s.parse::<IpAddr>() else { continue };
        let v: u128 = match (fam6, ip) {
            (false, IpAddr::V4(v4)) => {
                if v4.is_unspecified() || ip_s.split('.').any(|o| o.len() > 1 && o.starts_with('0')) {
                    continue;
                }
                u32::from(v4) as u128
            }
            (true, IpAddr::V6(v6)) => {
                if v6.is_unspecified() {
                    continue;
                }
                u128::from(v6)
            }
            (true, IpAddr::V4(v4)) => {
                if v4.is_unspecified() {
                    continue;
                }
                0xffff_0000_0000u128 | u32::from(v4) as u128
            }
            _ => continue,
        };
        vals.push(v);
    }
    vals.sort_unstable();
    vals.dedup();
    let mut stack: Vec<(u128, u32)> = Vec::new();
    for v in vals {
        stack.push((v, bits));
        loop {
            let n = stack.len();
            if n < 2 {
                break;
            }
            let (a, pa) = stack[n - 2];
            let (b, pb) = stack[n - 1];
            if pa != pb || pa == 0 {
                break;
            }
            let size: u128 = 1u128 << (bits - pa);
            if b != a + size || a % (size * 2) != 0 {
                break;
            }
            stack.truncate(n - 2);
            stack.push((a, pa - 1));
        }
    }
    // r201: 聚合后超 cap 时, 聚合块 (一条盖多 IP) 全留,
    // 单 IP 等距抽样覆盖全地址空间, 不再只留低段。
    if max > 0 && stack.len() > max {
        let (mut agg, singles): (Vec<_>, Vec<_>) =
            stack.into_iter().partition(|(_, p)| *p < bits);
        if agg.len() >= max {
            let step = agg.len() as f64 / max as f64;
            agg = (0..max).map(|i| agg[(i as f64 * step) as usize]).collect();
            stack = agg;
        } else {
            let slots = max - agg.len();
            if singles.len() > slots && slots > 0 {
                let step = singles.len() as f64 / slots as f64;
                agg.extend((0..slots).map(|i| singles[(i as f64 * step) as usize]));
            } else {
                agg.extend(singles);
            }
            agg.sort_unstable();
            stack = agg;
        }
    }
    stack
        .iter()
        .map(|(a, p)| {
            if fam6 {
                let seg = Ipv6Addr::from(*a).segments();
                let addr = seg.iter().map(|s| format!("{s:x}")).collect::<Vec<_>>().join(":");
                format!("{addr}/{p}")
            } else {
                format!("{}/{}", Ipv4Addr::from(*a as u32), p)
            }
        })
        .collect()
}

impl Ctx {
    fn gather(&self, fam: i32) -> Vec<String> {
        self.gather_cap(fam, self.max())
    }
    fn gather_cap(&self, fam: i32, cap: i64) -> Vec<String> {
        let text = read_lossy(&self.list_path());
        gather_cidrs(&text, fam == 6, cap.max(0) as usize)
    }
}

// ================= iptables 分桶灌装 =================

/// 生成分桶 restore 内容（入口豁免头 + app owner + DROP + 分发跳转）。
/// 返回 (restore 文本, 子链名表)。与 shell awk 生成器同结构同命名。
fn ipt_fill_content(entry: &str, fam: i32, cidrs: &[String], app: &[(i64, String)], pe: &ProxyExempt) -> (String, Vec<String>) {
    let (p, gen) = bucket_pat(entry);
    let pre = format!("{p}_{gen}");
    #[derive(Clone)]
    struct Item {
        addr: String,
        plen: u32,
        b1: u32,
        b2: u32,
        b3: u32,
    }
    let mut items: Vec<Item> = Vec::new();
    let mut leafcnt: HashMap<u32, usize> = HashMap::new();
    let mut leaf2cnt: HashMap<String, usize> = HashMap::new();
    let mut leaf3cnt: HashMap<String, usize> = HashMap::new();
    let mut midcnt: HashMap<u32, usize> = HashMap::new();
    for c in cidrs {
        let Some((addr, plen_s)) = c.split_once('/') else { continue };
        let Ok(plen) = plen_s.parse::<u32>() else { continue };
        if fam == 6 {
            if plen > 128 {
                continue;
            }
            let Ok(ip) = addr.parse::<Ipv6Addr>() else { continue };
            let seg = ip.segments();
            let (h1, h2) = (seg[0] as u32, seg[1] as u32);
            if plen >= 16 {
                *leafcnt.entry(h1).or_default() += 1;
            }
            if plen >= 24 {
                *leaf2cnt.entry(format!("{h1}:{}", h2 / 256)).or_default() += 1;
            }
            if plen >= 32 {
                *leaf3cnt.entry(format!("{h1}:{h2}")).or_default() += 1;
            }
            *midcnt.entry(h1 / 256).or_default() += 1;
            items.push(Item { addr: addr.to_string(), plen, b1: h1, b2: h2, b3: 0 });
        } else {
            if plen > 32 {
                continue;
            }
            let Ok(ip) = addr.parse::<Ipv4Addr>() else { continue };
            let o = ip.octets();
            let (b1, b2, b3) = (o[0] as u32, o[1] as u32, o[2] as u32);
            if plen >= 8 {
                *leafcnt.entry(b1).or_default() += 1;
            }
            if plen >= 16 {
                *leaf2cnt.entry(format!("{b1}:{b2}")).or_default() += 1;
            }
            if plen >= 24 {
                *leaf3cnt.entry(format!("{b1}:{b2}:{b3}")).or_default() += 1;
            }
            *midcnt.entry(b1 / 16).or_default() += 1;
            items.push(Item { addr: addr.to_string(), plen, b1, b2, b3 });
        }
    }
    let mut rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut chains: HashSet<String> = HashSet::new();
    // dispatch: (chain, dst, target, weight)，同 (chain,dst) 去重
    let mut dispatch: Vec<(String, String, String, usize)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let add_dispatch = |dispatch: &mut Vec<(String, String, String, usize)>,
                            seen: &mut HashSet<(String, String)>,
                            chains: &mut HashSet<String>,
                            chain: &str,
                            dst: String,
                            target: &str,
                            weight: usize| {
        if seen.insert((chain.to_string(), dst.clone())) {
            chains.insert(target.to_string());
            dispatch.push((chain.to_string(), dst, target.to_string(), weight));
        }
    };
    for it in &items {
        let (mid, leaf, leaf2, leaf3, chain) = if fam == 6 {
            let mid = format!("{pre}{:02x}", it.b1 / 256);
            let leaf = format!("{pre}{:04x}", it.b1);
            let leaf2 = format!("{pre}{:04x}{:02x}", it.b1, it.b2 / 256);
            let leaf3 = format!("{pre}{:04x}{:04x}", it.b1, it.b2);
            let lc = leafcnt.get(&it.b1).copied().unwrap_or(0);
            let l2 = leaf2cnt.get(&format!("{}:{}", it.b1, it.b2 / 256)).copied().unwrap_or(0);
            let chain = if it.plen < 8 {
                entry.to_string()
            } else if it.plen < 16 {
                mid.clone()
            } else if lc > 64 && l2 > 32 && it.plen >= 32 {
                leaf3.clone()
            } else if lc > 64 && l2 > 32 {
                leaf2.clone()
            } else if lc > 64 && it.plen >= 24 {
                leaf2.clone()
            } else if lc > 64 {
                mid.clone()
            } else {
                leaf.clone()
            };
            (mid, leaf, leaf2, leaf3, chain)
        } else {
            let mid = format!("{pre}{:x}", it.b1 / 16);
            let leaf = format!("{pre}{:02x}", it.b1);
            let leaf2 = format!("{pre}{:02x}{:02x}", it.b1, it.b2);
            let leaf3 = format!("{pre}{:02x}{:02x}{:02x}", it.b1, it.b2, it.b3);
            let lc = leafcnt.get(&it.b1).copied().unwrap_or(0);
            let l2 = leaf2cnt.get(&format!("{}:{}", it.b1, it.b2)).copied().unwrap_or(0);
            let chain = if it.plen < 4 {
                entry.to_string()
            } else if it.plen < 8 {
                mid.clone()
            } else if lc > 64 && l2 > 32 && it.plen >= 24 {
                leaf3.clone()
            } else if lc > 64 && l2 > 32 {
                leaf2.clone()
            } else if lc > 64 && it.plen >= 16 {
                leaf2.clone()
            } else if lc > 64 {
                mid.clone()
            } else {
                leaf.clone()
            };
            (mid, leaf, leaf2, leaf3, chain)
        };
        if fam == 6 {
            if chain != entry {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, entry,
                    format!("{:x}00::/8", it.b1 / 256), &mid, midcnt.get(&(it.b1 / 256)).copied().unwrap_or(0));
            }
            if chain == leaf {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &mid,
                    format!("{:x}::/16", it.b1), &leaf, leafcnt.get(&it.b1).copied().unwrap_or(0));
            }
            if chain == leaf2 || chain == leaf3 {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &mid,
                    format!("{:x}:{:x}00::/24", it.b1, it.b2 / 256), &leaf2,
                    leaf2cnt.get(&format!("{}:{}", it.b1, it.b2 / 256)).copied().unwrap_or(0));
            }
            if chain == leaf3 {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &leaf2,
                    format!("{:x}:{:x}::/32", it.b1, it.b2), &leaf3,
                    leaf3cnt.get(&format!("{}:{}", it.b1, it.b2)).copied().unwrap_or(0));
            }
        } else {
            if chain != entry {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, entry,
                    format!("{}.0.0.0/4", (it.b1 / 16) * 16), &mid, midcnt.get(&(it.b1 / 16)).copied().unwrap_or(0));
            }
            if chain == leaf {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &mid,
                    format!("{}.0.0.0/8", it.b1), &leaf, leafcnt.get(&it.b1).copied().unwrap_or(0));
            }
            if chain == leaf2 || chain == leaf3 {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &mid,
                    format!("{}.{}.0.0/16", it.b1, it.b2), &leaf2,
                    leaf2cnt.get(&format!("{}:{}", it.b1, it.b2)).copied().unwrap_or(0));
            }
            if chain == leaf3 {
                add_dispatch(&mut dispatch, &mut seen, &mut chains, &leaf2,
                    format!("{}.{}.{}.0/24", it.b1, it.b2, it.b3), &leaf3,
                    leaf3cnt.get(&format!("{}:{}:{}", it.b1, it.b2, it.b3)).copied().unwrap_or(0));
            }
        }
        chains.insert(chain.clone());
        rules.entry(chain.clone()).or_default().push(format!("-A {chain} -d {}/{} -j DROP", it.addr, it.plen));
    }
    let mut subs: Vec<String> = chains.into_iter().filter(|c| c != entry).collect();
    subs.sort();
    // 分发按桶大小降序（稳定排序，热点桶先匹配）
    dispatch.sort_by(|a, b| b.3.cmp(&a.3));
    let mut out = String::from("*filter\n");
    out.push_str(&format!(":{entry} - [0:0]\n"));
    for c in &subs {
        out.push_str(&format!(":{c} - [0:0]\n"));
    }
    out.push_str(&format!("-F {entry}\n"));
    for c in &subs {
        out.push_str(&format!("-F {c}\n"));
    }
    for m in &pe.marks {
        out.push_str(&proxy_mark_return_line(entry, *m));
        out.push('\n');
    }
    for u in &pe.uids {
        out.push_str(&format!("-A {entry} -m owner --uid-owner {u} -j RETURN\n"));
    }
    for (uid, mode) in app {
        let tgt = if mode == "allow" { "RETURN" } else { "DROP" };
        out.push_str(&format!("-A {entry} -m owner --uid-owner {uid} -j {tgt}\n"));
    }
    if let Some(rs) = rules.get(entry) {
        for r in rs {
            out.push_str(r);
            out.push('\n');
        }
    }
    for (chain, dst, target, _) in &dispatch {
        if chain == entry {
            out.push_str(&format!("-A {entry} -d {dst} -j {target}\n"));
        }
    }
    for c in &subs {
        if let Some(rs) = rules.get(c) {
            for r in rs {
                out.push_str(r);
                out.push('\n');
            }
        }
        for (chain, dst, target, _) in &dispatch {
            if chain == c {
                out.push_str(&format!("-A {c} -d {dst} -j {target}\n"));
            }
        }
    }
    out.push_str("COMMIT\n");
    (out, subs)
}

impl Ctx {
    fn ipt_fill(&self, bin: &str, entry: &str, fam: i32, cidrs: &[String]) -> bool {
        if valid_chain(entry, "") != entry {
            return false;
        }
        let app = self.app_rules_effective();
        let pe = self.proxy_exempt();
        let (content, subs) = ipt_fill_content(entry, fam, cidrs, &app, &pe);
        let restore = format!("{bin}-restore");
        let mut ok = false;
        if self.has(&restore) {
            // r176: 去 -t 预检 (7742条 restore 跑两遍, vivo
            // 持锁翻倍); -n 单事务, 格式失败才逐条兜底,
            // 撞锁放弃本轮不兜底 (r173)。
            // r177: restore 原无超时, vivo 慢提交可无限持锁;
            // 90s 杀掉 rc=124 走撞锁放弃。ipset 路径不动。
            let r = self.run_env(&restore, &["-w", "5", "-n"], Some(content.as_bytes()), &[], Some(Duration::from_secs(90)));
            if r.ok() {
                ok = true;
            } else if r.first_line().contains("xtables lock") || r.rc == 124 {
                self.log(&format!("{restore} 撞 xtables 锁放弃本轮（不逐条兜底）：{}", r.first_line()));
                return false;
            } else {
                self.log(&format!("{restore} 灌装失败（转逐条兜底）：{}", r.first_line()));
            }
        }
        if !ok {
            // r178: 大清单禁止逐条兜底 (7742条逐条exec是进程
            // 风暴源); restore 失败直接放弃本轮。
            if cidrs.len() > 500 {
                self.log(&format!("{restore} 失败且清单 {} 条>500，禁止逐条兜底放弃本轮", cidrs.len()));
                return false;
            }
            self.ipt(bin, "filter", &["-N", entry]);
            for c in &subs {
                self.ipt(bin, "filter", &["-N", c]);
            }
            self.ipt(bin, "filter", &["-F", entry]);
            for c in &subs {
                self.ipt(bin, "filter", &["-F", c]);
            }
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("-A ") {
                    let mut args: Vec<&str> = vec!["-A"];
                    args.extend(rest.split_whitespace());
                    let r = self.ipt(bin, "filter", &args);
                    if r.stderr.contains("xtables lock") || r.stdout.contains("xtables lock") {
                        self.log("逐条兜底撞 xtables 锁中止");
                        return false;
                    }
                }
            }
        }
        for old in self.ipt_subchains(bin, entry) {
            if !subs.contains(&old) {
                self.ipt(bin, "filter", &["-F", &old]);
                self.ipt(bin, "filter", &["-X", &old]);
            }
        }
        true
    }
    fn ipt_insert_jumps(&self, bin: &str, chain: &str) -> bool {
        let mut fail = false;
        for (proto, port) in SCOPE_ITEMS {
            let port_s = port.to_string();
            if !self.ipt(bin, "filter", &["-I", "OUTPUT", "1", "-p", proto, "--dport", &port_s, "-j", chain]).ok() {
                fail = true;
            }
        }
        fail
    }
    fn ipt_ensure_jumps(&self, bin: &str, chain: &str) -> bool {
        // r213: 单次 -S OUTPUT dump 判缺失, 不再 50 条逐条
        // -C exec (每条在挂 7 万条 xkernel 的 filter 表上
        // 全表解析, 开机灌装慢且与 daemon apply 抢锁;
        // 诊断1520 v6 跳转没挂上回退分桶截断 16384)。
        // 缺失插入后隔 500ms 再 dump 复验一轮, 撞锁瞬时
        // 失败不直接判死回退。
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            let dump = self.ipt(bin, "filter", &["-S", "OUTPUT"]);
            if !dump.ok() {
                continue;
            }
            let have = parse_output_jumps(&dump.stdout, chain);
            let missing: Vec<(&str, u16)> = SCOPE_ITEMS
                .iter()
                .copied()
                .filter(|(p, port)| !have.contains(&(p.to_string(), *port)))
                .collect();
            if missing.is_empty() {
                return true;
            }
            for (proto, port) in &missing {
                let port_s = port.to_string();
                let _ = self.ipt(
                    bin,
                    "filter",
                    &["-I", "OUTPUT", "1", "-p", proto, "--dport", &port_s, "-j", chain],
                );
            }
            if attempt == 1 {
                let dump2 = self.ipt(bin, "filter", &["-S", "OUTPUT"]);
                if dump2.ok() {
                    let have2 = parse_output_jumps(&dump2.stdout, chain);
                    return SCOPE_ITEMS
                        .iter()
                        .all(|(p, port)| have2.contains(&(p.to_string(), *port)));
                }
                return false;
            }
        }
        false
    }
    /// 单家族事务灌装：暂存链灌满→跳转切暂存→正式链重建→收尾只留正式
    /// 跳转；正式链灌不满回滚旧规则。返回 (生效条数, "ok"/"error:…"/"skip:…")。
    fn ipt_apply_fam(&self, fam: i32) -> (i64, String) {
        let bin = ipt_bin(fam);
        let ch = self.ichain(fam);
        let st = format!("{ch}_t");
        if !self.has(bin) {
            return (0, format!("skip:没有 {bin}"));
        }
        // r203: 从 xkernel/kernel 回退分桶时 gather 按原后端
        // cap (32768/65536) 取数, 分桶 restore 灌 2.8 万条
        // 失败/超时致 applied=0 (诊断0215)。分桶上限 16384。
        let ips = if self.backend_cached() == "iptables" {
            self.gather(fam)
        } else {
            self.gather_cap(fam, 16384)
        };
        let need = ips.len() as i64;
        let old = self.ipt_active(fam);
        let mut oldrules: Vec<String> = Vec::new();
        if !old.is_empty() {
            for line in self.ipt(bin, "filter", &["-S"]).stdout.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 2 && f[0] == "-A" && (f[1] == old || is_subchain(f[1], &old)) {
                    oldrules.push(line.to_string());
                }
            }
        }
        if need == 0 {
            self.ipt_drop(bin, &st);
            self.ipt_drop(bin, &ch);
            self.ipt_drop(bin, &format!("{ch}_n"));
            return (0, "ok".into());
        }
        // r177: 单遍灌正式链。旧版暂存+正式两遍 restore ×
        // 两族 = 4 次 7742 条持锁, vivo 锁被自家占满, daemon
        // apply 全程撞锁。restore -n 单事务提交本身原子
        // (content 带 -F+重填), 暂存舞步纯翻倍持锁。灌不满
        // 仍回滚 oldrules。永久root走ipset不经此路。
        if !self.ipt_fill(bin, &ch, fam, &ips) {
            return (self.ipt_count(bin, &old), "error:正式链灌装失败（filter 表不可用或撞 xtables 锁，下轮重试）".into());
        }
        let cv = self.ipt_count(bin, &ch);
        if cv < need {
            for sc in self.ipt_subchains(bin, &ch) {
                self.ipt(bin, "filter", &["-F", &sc]);
            }
            self.ipt(bin, "filter", &["-F", &ch]);
            for line in &oldrules {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 2 {
                    self.ipt(bin, "filter", &["-N", f[1]]);
                    self.ipt(bin, "filter", &f);
                }
            }
            self.ipt_ensure_jumps(bin, &ch);
            return (self.ipt_count(bin, &ch), format!("error:正式链只灌进 {cv}/{need} 条，已回滚到上一条可用链"));
        }
        self.ipt_ensure_jumps(bin, &ch);
        self.ipt_drop(bin, &st);
        self.ipt_drop(bin, &format!("{ch}_n"));
        self.ipt_drop(bin, &format!("{ch}_t"));
        let live = self.ipt_count(bin, &ch);
        let act = self.ipt_active(fam);
        let actn = self.ipt_count(bin, &act);
        if act != ch || live < need {
            // r183: 跳转没挂上无条件重挂再复检, 不以 live>=need
            // 为前提 (诊断 2009 灌满 392 后 OUTPUT 指空链,
            // 旧版只报错不自愈, applied=0)。
            if self.ipt_ensure_jumps(bin, &ch) && self.ipt_active(fam) == ch && live >= need {
                return (live, "ok".into());
            }
            self.ipt_drop(bin, &st);
            return (
                live,
                format!("error:OUTPUT 现在指着 {}（{actn} 条），不是正式链 {ch}", if act.is_empty() { "空" } else { &act }),
            );
        }
        (live, "ok".into())
    }
    fn ipt_off_fam(&self, fam: i32) {
        let bin = ipt_bin(fam);
        if !self.has(bin) {
            return;
        }
        let ch = self.ichain(fam);
        for c in [ch.clone(), format!("{ch}_t"), format!("{ch}_n"), guard_chain(fam).to_string(), doq_chain(fam).to_string()] {
            self.ipt_drop(bin, &c);
        }
        let _ = crate::xdirect::clear(fam);
    }
    fn ipt_off_all(&self) {
        self.ipt_off_fam(4);
        self.ipt_off_fam(6);
    }
}

// ================= ipset / nft 后端 =================

fn set_name(fam: i32) -> &'static str {
    if fam == 6 { "NORA_AD_IP6" } else { "NORA_AD_IP" }
}

impl Ctx {
    fn ipset_ensure_chain(&self, bin: &str, ch: &str, set: &str) {
        self.ipt(bin, "filter", &["-N", ch]);
        let scope: HashSet<(String, String)> =
            SCOPE_ITEMS.iter().map(|(p, port)| (p.to_string(), port.to_string())).collect();
        // 删 scope 外陈旧 set DROP
        for line in self.ipt(bin, "filter", &["-S", ch]).stdout.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 && f[0] == "-A" && f[1] == ch && line.contains(&format!("-m set --match-set {set} dst -j DROP")) {
                let mut proto = "";
                let mut dport = "";
                let mut dports = "";
                for i in 0..f.len() - 1 {
                    if f[i] == "-p" {
                        proto = f[i + 1];
                    }
                    if f[i] == "--dport" {
                        dport = f[i + 1];
                    }
                    if f[i] == "--dports" {
                        dports = f[i + 1];
                    }
                }
                // r200 multiport 形态: 端口集恰为期望分片
                // (15/10) 才保留; 旧 12 端口整集在此删掉收敛,
                // 尾部先加新分片后删逐端口, 无漏放窗口。
                let mp_ok = !dports.is_empty()
                    && guard_port_chunks().iter().any(|c| c == dports);
                if !mp_ok && !scope.contains(&(proto.to_string(), dport.to_string())) {
                    if !dports.is_empty() {
                        self.ipt(bin, "filter", &["-D", ch, "-p", proto, "-m", "multiport", "--dports", dports, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]);
                    } else if !dport.is_empty() {
                        self.ipt(bin, "filter", &["-D", ch, "-p", proto, "--dport", dport, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]);
                    }
                }
            }
        }
        // 删 scope 外陈旧 OUTPUT 跳转
        loop {
            let out = self.ipt(bin, "filter", &["-S", "OUTPUT"]).stdout;
            let mut n = 0usize;
            let mut hit = None;
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 2 && f[0] == "-A" && f[1] == "OUTPUT" {
                    n += 1;
                    if f.len() >= 4 && f[f.len() - 2] == "-j" && f[f.len() - 1] == ch {
                        let mut proto = "";
                        let mut dport = "";
                        let mut dports = "";
                        for i in 0..f.len() - 1 {
                            if f[i] == "-p" {
                                proto = f[i + 1];
                            }
                            if f[i] == "--dport" {
                                dport = f[i + 1];
                            }
                            if f[i] == "--dports" {
                                dports = f[i + 1];
                            }
                        }
                        let mp_ok = !dports.is_empty()
                            && guard_port_chunks().iter().any(|c| c == dports);
                        if !mp_ok && !scope.contains(&(proto.to_string(), dport.to_string())) {
                            hit = Some(n);
                            break;
                        }
                    }
                }
            }
            let Some(num) = hit else { break };
            if !self.ipt(bin, "filter", &["-D", "OUTPUT", &num.to_string()]).ok() {
                break;
            }
        }
        // r154 豁免头（三认）：mark+uid0 RETURN* + uid RETURN*
        // 必须恰为当前有效集且在链首（-S 打印 mark 为 hex，
        // mark 带 owner uid0 防 app TPROXY 包绕 IP DROP）。uid
        // 变/模式变/核心上下线/旧无 uid 头都走这里重建头，
        // scope DROP 规则不动（无漏放窗口：删头瞬间包仍被
        // scope DROP 拦，豁免短暂失效只会误拦代理一瞬，不会
        // 放行广告）。
        let pe = self.proxy_exempt();
        let expected_head: Vec<String> = pe
            .marks
            .iter()
            .map(|m| proxy_mark_head_line(ch, *m))
            .chain(
                pe.uids
                    .iter()
                    .map(|u| format!("-A {ch} -m owner --uid-owner {u} -j RETURN")),
            )
            .collect();
        let listing = self.ipt(bin, "filter", &["-S", ch]).stdout;
        let head: Vec<String> = listing
            .lines()
            .filter(|l| l.starts_with("-A "))
            .take(expected_head.len())
            .map(|s| s.to_string())
            .collect();
        if head != expected_head {
            // 删全部旧豁免 RETURN（mark 无 uid 旧形态、mark+uid0
            // 新形态、纯 owner 按 listing 实际形态删；uid0/旧
            // proxy uid/app allow 都会在下面按当前集重插，app
            // block DROP 不动）
            for spec in exempt_head_delete_specs(&listing, ch) {
                let args: Vec<&str> = spec.iter().map(|s| s.as_str()).collect();
                while self.ipt(bin, "filter", &args).ok() {}
            }
            // 逆序插回链首 -> 正序 head
            for u in pe.uids.iter().rev() {
                let us = u.to_string();
                self.ipt(bin, "filter", &["-I", ch, "1", "-m", "owner", "--uid-owner", &us, "-j", "RETURN"]);
            }
            for m in pe.marks.iter().rev() {
                let ms = format!("{m}/{m}");
                self.ipt(bin, "filter", &["-I", ch, "1", "-m", "mark", "--mark", &ms, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
            }
        }
        // app owner 规则：删全部非豁免旧 owner，再插到豁免头之后
        // （proxy uid 的 RETURN 在头里，不删）
        let pe_uid_strs: HashSet<String> = pe.uids.iter().map(|u| u.to_string()).collect();
        let mut old_uids: HashSet<String> = HashSet::new();
        for line in self.ipt(bin, "filter", &["-S", ch]).stdout.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            for i in 0..f.len().saturating_sub(1) {
                if f[i] == "--uid-owner" && !pe_uid_strs.contains(f[i + 1]) {
                    old_uids.insert(f[i + 1].to_string());
                }
            }
        }
        for uid in &old_uids {
            while self.ipt(bin, "filter", &["-D", ch, "-m", "owner", "--uid-owner", uid, "-j", "RETURN"]).ok() {}
            while self.ipt(bin, "filter", &["-D", ch, "-m", "owner", "--uid-owner", uid, "-j", "DROP"]).ok() {}
        }
        // proxy uid 的 app DROP 残留清掉（豁免头 RETURN 在前，
        // DROP 本就不可达，留着只会逐轮重复堆积）
        for u in &pe.uids {
            if *u != 0 {
                let us = u.to_string();
                while self.ipt(bin, "filter", &["-D", ch, "-m", "owner", "--uid-owner", &us, "-j", "DROP"]).ok() {}
            }
        }
        let mut pos = expected_head.len() + 1;
        for (uid, mode) in self.app_rules_effective() {
            if pe.uids.contains(&(uid as i32)) {
                continue; // 豁免头已 RETURN，app 规则对 proxy uid 不生效
            }
            let tgt = if mode == "allow" { "RETURN" } else { "DROP" };
            let uid_s = uid.to_string();
            let pos_s = pos.to_string();
            if self.ipt(bin, "filter", &["-I", ch, &pos_s, "-m", "owner", "--uid-owner", &uid_s, "-j", tgt]).ok() {
                pos += 1;
            }
        }
        // r166/r200: xt_multiport 探测 (真加真删一条 RETURN,
        // 用首分片 15 端口探), 通过则 scope 50 条 set DROP +
        // 50 条 OUTPUT 跳转合并为各 4 条 (udp/tcp x 15+10
        // 分片)。先加 multiport 再删旧逐端口, 无漏放窗口;
        // 不支持保持逐端口形态。
        let chunks = guard_port_chunks();
        let probe_csv = &chunks[0];
        let multiport = self
            .ipt(bin, "filter", &["-A", ch, "-p", "tcp", "-m", "multiport", "--dports", probe_csv, "-j", "RETURN"])
            .ok()
            && {
                self.ipt(bin, "filter", &["-D", ch, "-p", "tcp", "-m", "multiport", "--dports", probe_csv, "-j", "RETURN"]);
                true
            };
        if multiport {
            for proto in ["udp", "tcp"] {
                for ports_csv in &chunks {
                    if !self.ipt(bin, "filter", &["-C", ch, "-p", proto, "-m", "multiport", "--dports", ports_csv, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]).ok() {
                        self.ipt(bin, "filter", &["-A", ch, "-p", proto, "-m", "multiport", "--dports", ports_csv, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]);
                    }
                    if !self.ipt(bin, "filter", &["-C", "OUTPUT", "-p", proto, "-m", "multiport", "--dports", ports_csv, "-j", ch]).ok() {
                        self.ipt(bin, "filter", &["-I", "OUTPUT", "1", "-p", proto, "-m", "multiport", "--dports", ports_csv, "-j", ch]);
                    }
                }
            }
            // multiport 已在位, 删旧逐端口形态 (重复删无害)
            for (proto, port) in SCOPE_ITEMS {
                let port_s = port.to_string();
                while self.ipt(bin, "filter", &["-D", ch, "-p", proto, "--dport", &port_s, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]).ok() {}
                while self.ipt(bin, "filter", &["-D", "OUTPUT", "-p", proto, "--dport", &port_s, "-j", ch]).ok() {}
            }
        } else {
            for (proto, port) in SCOPE_ITEMS {
                let port_s = port.to_string();
                if !self.ipt(bin, "filter", &["-C", ch, "-p", proto, "--dport", &port_s, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]).ok() {
                    self.ipt(bin, "filter", &["-A", ch, "-p", proto, "--dport", &port_s, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]);
                }
                if !self.ipt(bin, "filter", &["-C", "OUTPUT", "-p", proto, "--dport", &port_s, "-j", ch]).ok() {
                    self.ipt(bin, "filter", &["-I", "OUTPUT", "1", "-p", proto, "--dport", &port_s, "-j", ch]);
                }
            }
            // 回退形态下删 multiport 残留 (逐端口已在位);
            // 含 r199 旧 12 端口整集形态一并清。
            let old_csv = "443,8443,2053,2083,2087,2096,9443,8080,8888,8000,8081,9000";
            for proto in ["udp", "tcp"] {
                for ports_csv in chunks.iter().map(|s| s.as_str()).chain([old_csv]) {
                    while self.ipt(bin, "filter", &["-D", ch, "-p", proto, "-m", "multiport", "--dports", ports_csv, "-m", "set", "--match-set", set, "dst", "-j", "DROP"]).ok() {}
                    while self.ipt(bin, "filter", &["-D", "OUTPUT", "-p", proto, "-m", "multiport", "--dports", ports_csv, "-j", ch]).ok() {}
                }
            }
        }
    }
    fn ipset_apply_fam(&self, fam: i32) -> (i64, String) {
        let bin = ipt_bin(fam);
        let ch = self.ichain(fam);
        let set = set_name(fam);
        let tmp = format!("{set}_t");
        if self.ipset_bin().is_none() {
            return (0, "error:ipset 命令缺失".into());
        }
        if !self.has(bin) {
            return (0, format!("skip:没有 {bin}"));
        }
        let cidrs = self.gather(fam);
        let need = cidrs.len() as i64;
        if need == 0 && self.ipt_total_fam(fam) > 0 {
            return (0, format!("error:v{fam} 清单 {} 条但 gather 为空（灌装未执行，旧集合保留）", self.ipt_total_fam(fam)));
        }
        let family = if fam == 6 { "inet6" } else { "inet" };
        // r203: 与 kdirect 同参数 (hashsize4096/maxelem131072),
        // 同名集合跨后端共用, 参数不一致 create -exist 被
        // 内核 EINVAL (诊断0215 restore line1 Invalid argument)。
        // tmp 先拆再建: 旧 tmp 可能是旧参数/旧族残留, 拆掉
        // 重建; 正式集 create 失败忽略, swap 换参数。
        self.ipset(&["destroy", &tmp]);
        self.ipset(&["create", set, "hash:net", "family", family, "hashsize", "4096", "maxelem", "131072", "-exist"]);
        let mut rf = format!("create {tmp} hash:net family {family} hashsize 4096 maxelem 131072 -exist\nflush {tmp}\n");
        for c in &cidrs {
            rf.push_str(&format!("add {tmp} {c} -exist\n"));
        }
        rf.push_str(&format!("swap {tmp} {set}\ndestroy {tmp}\n"));
        let r = self.ipset_stdin(&["restore", "-exist"], rf.as_bytes());
        if !r.ok() {
            self.log(&format!("ipset restore v{fam} 失败 rc={}: {}", r.rc, r.first_line()));
            self.ipset(&["destroy", &tmp]);
            return (0, "error:ipset restore 灌装失败".into());
        }
        self.ipset_ensure_chain(bin, &ch, set);
        let live = {
            let out = self.ipset(&["list", set]).stdout;
            let mut f = false;
            let mut n = 0i64;
            for line in out.lines() {
                if line.starts_with("Members:") {
                    f = true;
                    continue;
                }
                if f && !line.trim().is_empty() {
                    n += 1;
                }
            }
            n
        };
        if live < need {
            return (live, format!("error:ipset 集合只灌进 {live}/{need} 条"));
        }
        (live, "ok".into())
    }
    /// r185 内核直写灌装一族; 失败 Err 由 apply_inner 回退分桶。
    fn kernel_apply_fam(&self, fam: i32) -> (i64, String) {
        let bin = ipt_bin(fam);
        let ch = self.ichain(fam);
        let set = set_name(fam);
        if !self.has(bin) {
            return (0, format!("skip:没有 {bin}"));
        }
        let cidrs = self.gather(fam);
        let need = cidrs.len() as i64;
        if need == 0 && self.ipt_total_fam(fam) > 0 {
            return (0, format!("error:v{fam} 清单 {} 条但 gather 为空（灌装未执行，旧集合保留）", self.ipt_total_fam(fam)));
        }
        match crate::kdirect::apply_fam(fam, set, &cidrs) {
            Ok(n) => {
                self.ipset_ensure_chain(bin, &ch, set);
                (n, "ok".into())
            }
            Err(e) => {
                self.log(&format!("内核直写 v{fam} 灌装失败: {e}"));
                (0, format!("error:内核直写灌装失败（{e}）"))
            }
        }
    }

    fn xkernel_apply_fam(&self, fam: i32) -> (i64, String) {
        let bin = ipt_bin(fam);
        let ch = self.ichain(fam);
        if !self.has(bin) { return (0, format!("skip:没有 {bin}")); }
        let cidrs = self.gather(fam);
        let need = cidrs.len() as i64;
        if need == 0 && self.ipt_total_fam(fam) > 0 {
            return (0, format!("error:v{fam} 清单 {} 条但 gather 为空（灌装未执行，旧规则保留）", self.ipt_total_fam(fam)));
        }
        if !self.filter_readable(fam) {
            return (0, format!("error:filter v{fam} 表不可用（iptables abort），已 raw 摘直写链仍未恢复"));
        }
        let direct = match crate::xdirect::entry_name(fam) { Ok(x)=>x, Err(e)=>return (0,format!("error:{e}")) };
        // 小头链: 豁免/app + 跳直写链; 大清单不经 restore
        let pe = self.proxy_exempt();
        let mut content = format!("*filter\n:{ch} - [0:0]\n:{direct} - [0:0]\n-F {ch}\n");
        for m in &pe.marks { content.push_str(&proxy_mark_return_line(&ch, *m)); content.push('\n'); }
        for u in &pe.uids { content.push_str(&format!("-A {ch} -m owner --uid-owner {u} -j RETURN\n")); }
        for (uid, mode) in self.app_rules_effective() {
            if pe.uids.contains(&(uid as i32)) { continue; }
            let tgt = if mode == "allow" { "RETURN" } else { "DROP" };
            content.push_str(&format!("-A {ch} -m owner --uid-owner {uid} -j {tgt}\n"));
        }
        content.push_str(&format!("-A {ch} -j {direct}\nCOMMIT\n"));
        let restore = format!("{bin}-restore");
        let mut r = self.run_env(&restore, &["-w","5","-n"], Some(content.as_bytes()), &[], Some(Duration::from_secs(30)));
        if !r.ok() {
            // r204: 头链 restore 失败多为 KDX 大表残留让
            // libiptc 解析 abort; raw 摘残留后重试一次,
            // 不让前置检查一票否决 raw 通道。
            self.log(&format!("规则直写 v{fam} 头链失败 rc={} {}, raw 摘残留重试", r.rc, r.first_line()));
            let _ = crate::xdirect::clear_force(fam);
            r = self.run_env(&restore, &["-w","5","-n"], Some(content.as_bytes()), &[], Some(Duration::from_secs(30)));
        }
        if !r.ok() { return (0, format!("error:规则直写头链失败 rc={}（{}）", r.rc, r.first_line())); }
        // r202: cap 提至 32768 后整表 SET_REPLACE 若被内核
        // 拒 (表过大等), 降档 16384/8192 重试再回退分桶,
        // 不让提 cap 反而整段失效。
        let mut cidrs = cidrs;
        let mut need = need;
        let mut attempt = crate::xdirect::apply_fam(fam, &cidrs);
        for cap in [32768i64, 16384, 8192] {
            if attempt.is_ok() || need <= cap {
                break;
            }
            self.log(&format!("规则直写 v{fam} {need} 条失败降档 {cap} 重试"));
            cidrs = self.gather_cap(fam, cap);
            need = cidrs.len() as i64;
            attempt = crate::xdirect::apply_fam(fam, &cidrs);
        }
        match attempt {
            Ok(n) => {
                // r204: 灌后 raw 读表验自家链头, 不经
                // iptables -S (大表 libiptc abort 会误杀好表)。
                match crate::xdirect::verify(fam) {
                    Ok(heads) if heads > 0 => {}
                    Ok(_) => {
                        return (0, format!("error:规则直写 v{fam} 灌后 raw 验表无自家链头"));
                    }
                    Err(e) => {
                        self.log(&format!("规则直写 v{fam} 灌后 raw 验表失败: {e}"));
                        return (0, format!("error:规则直写 v{fam} 灌后 raw 验表失败（{e}）"));
                    }
                }
                if !self.ipt_ensure_jumps(bin, &ch) {
                    return (n, "error:规则直写 OUTPUT 跳转没挂上".into());
                }
                for old in self.ipt_subchains(bin, &ch) {
                    self.ipt(bin, "filter", &["-F", &old]);
                    self.ipt(bin, "filter", &["-X", &old]);
                }
                if n < need { return (n, format!("error:规则直写只灌进 {n}/{need} 条")); }
                (n, "ok".into())
            }
            Err(e) => { self.log(&format!("内核规则直写 v{fam} 失败: {e}")); (0, format!("error:内核规则直写失败（{e}）")) }
        }
    }
    fn nft_apply(&self) -> (i64, i64, String) {
        let tab = "nora_quic_ip";
        if !self.has("nft") {
            return (0, 0, "error:nft 命令缺失".into());
        }
        let c4 = self.gather(4);
        let c6 = self.gather(6);
        let (n4, n6) = (c4.len() as i64, c6.len() as i64);
        self.run("nft", &["add", "table", "inet", tab]);
        self.run("nft", &["add", "set", "inet", tab, "ip4", "{ type ipv4_addr; flags interval; }"]);
        self.run("nft", &["add", "set", "inet", tab, "ip6", "{ type ipv6_addr; flags interval; }"]);
        self.run("nft", &["add", "chain", "inet", tab, "output", "{ type filter hook output priority -10; policy accept; }"]);
        let mut f = format!("flush set inet {tab} ip4\nflush set inet {tab} ip6\n");
        if n4 > 0 {
            f.push_str(&format!("add element inet {tab} ip4 {{ {} }}\n", c4.join(", ")));
        }
        if n6 > 0 {
            f.push_str(&format!("add element inet {tab} ip6 {{ {} }}\n", c6.join(", ")));
        }
        f.push_str(&format!("flush chain inet {tab} output\n"));
        let pe = self.proxy_exempt();
        for m in &pe.marks {
            f.push_str(&nft_proxy_mark_rule(tab, *m));
            f.push('\n');
        }
        for u in &pe.uids {
            f.push_str(&format!("add rule inet {tab} output meta skuid {u} accept\n"));
        }
        for (uid, mode) in self.app_rules_effective() {
            if mode == "allow" {
                f.push_str(&format!("add rule inet {tab} output meta skuid {uid} accept\n"));
            } else {
                f.push_str(&format!("add rule inet {tab} output meta skuid {uid} counter drop\n"));
            }
        }
        // r166: 端口集合并, 24 条 -> 4 条
        let ports_set = GUARD_PORTS.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ");
        for proto in ["udp", "tcp"] {
            f.push_str(&format!("add rule inet {tab} output {proto} dport {{ {ports_set} }} ip daddr @ip4 counter drop\n"));
            f.push_str(&format!("add rule inet {tab} output {proto} dport {{ {ports_set} }} ip6 daddr @ip6 counter drop\n"));
        }
        let path = self.d(&format!("ipblk.nft.{}", std::process::id()));
        write_text(&path, &f);
        let r = self.run("nft", &["-f", &path.to_string_lossy()]);
        let _ = std::fs::remove_file(&path);
        if !r.ok() {
            return (0, 0, "error:nft -f 事务灌装失败".into());
        }
        (n4, n6, "ok".into())
    }
    fn ipset_off(&self) {
        if self.backend_cached() != "iptables" {
            if self.has("iptables") {
                let ch = self.ichain(4);
                self.ipt_drop("iptables", &ch);
                self.ipt_drop("iptables", &format!("{ch}_t"));
            }
            if self.has("ip6tables") {
                let ch = self.ichain(6);
                self.ipt_drop("ip6tables", &ch);
                self.ipt_drop("ip6tables", &format!("{ch}_t"));
            }
        }
        if self.ipset_bin().is_some() {
            for sn in ["NORA_AD_IP", "NORA_AD_IP6", "NORA_AD_IP_t", "NORA_AD_IP6_t", "NORA_QP_SET"] {
                self.ipset(&["destroy", sn]);
            }
        }
        crate::kdirect::destroy_sets();
    }
    fn nft_off(&self) {
        if self.has("nft") {
            self.run("nft", &["delete", "table", "inet", "nora_quic_ip"]);
            self.run("nft", &["delete", "table", "inet", "nora_qp_probe"]);
        }
    }
    fn probe_residue_clean(&self) {
        for bin in ["iptables", "ip6tables"] {
            if self.has(bin) {
                for pc in ["NORA_QP_IPT4", "NORA_QP_IPT6", "NORA_QP_SETCH"] {
                    self.ipt_drop(bin, pc);
                }
            }
        }
    }
    fn mark_cleanup(&self) {
        let mut uids = vec!["0".to_string()];
        if let Ok(m) = std::fs::metadata("/data/data/com.boxproxy.box") {
            let u = m.uid();
            if u != 0 {
                uids.push(u.to_string());
            }
        }
        for bin in ["iptables", "ip6tables"] {
            if !self.has(bin) {
                continue;
            }
            for u in &uids {
                while self
                    .ipt(bin, "mangle", &["-D", "OUTPUT", "-m", "owner", "--uid-owner", u, "-j", "MARK", "--set-xmark", "0x4e520010/0x4e520010"])
                    .ok()
                {}
            }
        }
    }
    /// 三后端全拆（app uid 专用链不在这里拆，独立于档位/后端）。
    fn rules_off(&self) {
        self.stop_worker();
        self.mark_cleanup();
        // r155: 摘旧版自家 eBPF 程序残留（只摘 nora_ebpf）+ 清 state
        crate::legacy_ebpf::detach_ours();
        let _ = std::fs::remove_file(self.d("ipblk.ebpf.state"));
        self.net_bypass_off();
        self.ipt_off_all();
        self.ipset_off();
        self.nft_off();
        self.probe_residue_clean();
        for lc in ["NORA_QUIC_IP4", "NORA_QUIC_IP6", "NORA_AD_443", "NORA_AD_443_6", "NORA_AD_DOQ", "NORA_AD_DOQ6"] {
            if self.has("iptables") {
                self.ipt_drop("iptables", lc);
            }
            if self.has("ip6tables") {
                self.ipt_drop("ip6tables", lc);
            }
        }
        if self.has("nft") {
            self.run("nft", &["delete", "table", "inet", "nora_quic_ip"]);
            self.run("nft", &["delete", "table", "inet", "nora_qp_probe"]);
        }
    }
    fn count_fam(&self, fam: i32) -> i64 {
        if self.backend_cached() == "nft" {
            let set = if fam == 6 { "@ip6 " } else { "@ip4 " };
            let out = self.run("nft", &["list", "chain", "inet", "nora_quic_ip", "output"]).stdout;
            for line in out.lines() {
                if line.contains(set) {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    for i in 0..f.len().saturating_sub(1) {
                        if f[i] == "packets" {
                            return parse_i64(f[i + 1]);
                        }
                    }
                }
            }
            0
        } else {
            self.ipt_live(fam).1
        }
    }
    /// scope 12 项跳转/规则齐全才算在位。
    fn rules_state(&self, fam: i32) -> i32 {
        let need = SCOPE_ITEMS.len() as i64;
        let count_jumps = |bin: &str, ch: &str| -> i64 {
            if !self.has(bin) {
                return 0;
            }
            // r166: 按覆盖端口数计 (multiport 一条覆盖六端口)
            self.ipt_w(bin, "1", "filter", &["-S", "OUTPUT"])
                .stdout
                .lines()
                .filter(|l| l.trim_end().ends_with(&format!("-j {ch}")))
                .map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    let mut n = 0i64;
                    for i in 0..f.len().saturating_sub(1) {
                        if f[i] == "--dport" {
                            n += 1;
                        } else if f[i] == "--dports" {
                            n += f[i + 1].split(',').count() as i64;
                        }
                    }
                    if n == 0 { SCOPE_ITEMS.len() as i64 } else { n }
                })
                .sum()
        };
        let n = match self.backend_cached().as_str() {
            "kernel" | "xkernel" | "ipset" => count_jumps(ipt_bin(fam), &self.ichain(fam)),
            "nft" => {
                let set = if fam == 6 { "@ip6 " } else { "@ip4 " };
                // 按覆盖端口数计: dport { a, b, ... } 一条覆盖多端口
                self.run("nft", &["list", "chain", "inet", "nora_quic_ip", "output"])
                    .stdout
                    .lines()
                    .filter(|l| l.contains(set))
                    .map(|l| {
                        if let Some(i) = l.find("dport {") {
                            let rest = &l[i + 7..];
                            if let Some(j) = rest.find('}') {
                                return rest[..j].split(',').filter(|x| !x.trim().is_empty()).count() as i64;
                            }
                        }
                        1
                    })
                    .sum()
            }
            "iptables" | "unknown" => count_jumps(ipt_bin(fam), &self.ichain(fam)),
            _ => 0,
        };
        if n >= need { 1 } else { 0 }
    }
}

// ================= apply =================

impl Ctx {
    fn apply_mark(&self, class: &str, note: &str) {
        let body = format!(
            "updated={}\nbackend={}\napplied4=0\napplied6=0\napplied_total=0\napply_ok=0\nstate_class={class}\nstate_text={note}\napply_note={note}\n",
            now_stamp(),
            self.backend_cached()
        );
        write_atomic(&self.d("ipblk.apply"), &body);
    }
    /// r175: 直调 apply (boot/restore/cmd) 与 sync 共用单飞锁。
    /// 旧版直调绕锁, 与 sync 并发灌装互相 flush 暂存链
    /// (诊断1713 暂存链只灌进约4900/7742)。
    pub fn apply(&self) -> bool {
        crate::ipt::reap_orphan_iptables();
        let Some(tok) = self.acquire_sync_lock() else {
            self.log("apply 对方灌装中，本轮跳过");
            return false;
        };
        let rc = self.apply_inner();
        self.release_sync_lock(&tok);
        rc
    }
    fn apply_inner(&self) -> bool {
        crate::ipt::reap_orphan_iptables();
        if !self.master_enabled() {
            return false;
        }
        let app_err = if self.app_sync() { "" } else { "app_uid_chain_sync_failed" };
        self.net_filter();
        let cap = self.max();
        let (mut a4, mut a6, mut v4, mut v6, mut cut, mut i6) = (0i64, 0i64, 0i64, 0i64, 0i64, 0i32);
        let mut err = app_err.to_string();
        let mut note = String::new();
        let mut effective = self.fallback_cached();
        let pe = self.proxy_exempt();
        if !self.list_path().is_file() {
            note = "no_list".into();
        } else if self.backend() == "none" {
            err = format!(
                "no_backend：自研/ipset/iptables 都不可用（{}），IP 层未生效，UDP443 由守护 NFQUEUE QUIC 解析兜底",
                self.backend_all_why()
            );
            effective = "none".into();
        } else {
            v4 = self.ipt_total_fam(4);
            v6 = self.ipt_total_fam(6);
            if self.ipt6_ok() {
                i6 = 1;
            }
            let bk = self.fallback_cached();
            effective = bk.clone();
            match bk.as_str() {
                "kernel" | "xkernel" | "ipset" => self.nft_off(),
                "nft" => {
                    self.ipset_off();
                    self.ipt_off_all();
                }
                "iptables" => {
                    self.ipset_off();
                    self.nft_off();
                }
                _ => {}
            }
            match bk.as_str() {
                "nft" => {
                    let (x4, x6, m) = self.nft_apply();
                    a4 = x4;
                    a6 = x6;
                    i6 = 1;
                    if m != "ok" {
                        err = m;
                    }
                }
                "kernel" => {
                    let (x4, m4) = self.kernel_apply_fam(4);
                    a4 = x4;
                    let mut m6 = "skip:没有可用 ip6tables".to_string();
                    if i6 == 1 {
                        let (x6, mm6) = self.kernel_apply_fam(6);
                        a6 = x6;
                        m6 = mm6;
                    }
                    // 直写失败回退分桶, 不让 IP 层整段失效
                    if m4 != "ok" && !m4.starts_with("skip") {
                        self.log(&format!("内核直写 v4 失败回退 ipset: {m4}"));
                        let (fx, fm) = self.ipset_apply_fam(4);
                        a4 = fx;
                        if fm == "ok" {
                            effective = "ipset".into();
                        } else {
                            self.log(&format!("ipset v4 失败回退 iptables 分桶: {fm}"));
                            let (fx, fm) = self.ipt_apply_fam(4);
                            a4 = fx;
                            if fm == "ok" {
                                effective = "iptables".into();
                            } else {
                                err = fm;
                            }
                        }
                    }
                    if m6 != "ok" && !m6.starts_with("skip") && err.is_empty() {
                        self.log(&format!("内核直写 v6 失败回退 ipset: {m6}"));
                        let (fx, fm) = self.ipset_apply_fam(6);
                        a6 = fx;
                        if fm != "ok" {
                            self.log(&format!("ipset v6 失败回退 iptables 分桶: {fm}"));
                            let (fx, fm) = self.ipt_apply_fam(6);
                            a6 = fx;
                            if fm != "ok" {
                                err = fm;
                            }
                        }
                    }
                }

                "xkernel" => {
                    let (x4, m4) = self.xkernel_apply_fam(4);
                    a4 = x4;
                    let mut m6 = "skip:没有可用 ip6tables".to_string();
                    if i6 == 1 {
                        let (x6, mm6) = self.xkernel_apply_fam(6);
                        a6 = x6; m6 = mm6;
                    }
                    // r189 优先级: 自研 > ipset > iptables。
                    if m4 != "ok" && !m4.starts_with("skip") {
                        self.log(&format!("规则直写 v4 失败回退 ipset: {m4}"));
                        let (fx, fm) = self.ipset_apply_fam(4); a4 = fx;
                        if fm == "ok" {
                            effective = "ipset".into();
                        } else {
                            self.log(&format!("ipset v4 失败回退 iptables 分桶: {fm}"));
                            let (fx, fm) = self.ipt_apply_fam(4); a4 = fx;
                            if fm == "ok" { effective = "iptables".into(); } else { err = fm; }
                        }
                    }
                    if m6 != "ok" && !m6.starts_with("skip") && err.is_empty() {
                        self.log(&format!("规则直写 v6 失败回退 ipset: {m6}"));
                        let (fx, fm) = self.ipset_apply_fam(6); a6 = fx;
                        if fm != "ok" {
                            self.log(&format!("ipset v6 失败回退 iptables 分桶: {fm}"));
                            let (fx, fm) = self.ipt_apply_fam(6); a6 = fx;
                            if fm != "ok" { err = fm; }
                        }
                    }
                }
                "ipset" => {
                    let (x4, m4) = self.ipset_apply_fam(4);
                    a4 = x4;
                    let mut m6 = "skip:没有可用 ip6tables".to_string();
                    if i6 == 1 {
                        let (x6, mm6) = self.ipset_apply_fam(6);
                        a6 = x6;
                        m6 = mm6;
                    }
                    if m4 != "ok" {
                        self.log(&format!("ipset v4 失败回退 iptables 分桶: {m4}"));
                        let (fx, fm) = self.ipt_apply_fam(4);
                        a4 = fx;
                        if fm == "ok" {
                            effective = "iptables".into();
                        } else {
                            err = fm;
                        }
                    }
                    if m6 != "ok" && !m6.starts_with("skip") && err.is_empty() {
                        self.log(&format!("ipset v6 失败回退 iptables 分桶: {m6}"));
                        let (fx, fm) = self.ipt_apply_fam(6);
                        a6 = fx;
                        if fm != "ok" {
                            err = fm;
                        }
                    }
                }
                _ => {
                    let (x4, m4) = self.ipt_apply_fam(4);
                    a4 = x4;
                    let mut m6 = "skip:没有可用 ip6tables".to_string();
                    if i6 == 1 {
                        let (x6, mm6) = self.ipt_apply_fam(6);
                        a6 = x6;
                        m6 = mm6;
                    }
                    if m4 != "ok" {
                        err = if m4.is_empty() { "ipt4_failed".into() } else { m4 };
                    }
                    if m6 != "ok" && !m6.starts_with("skip") && err.is_empty() {
                        err = m6;
                    }
                }
            }
            if v4 > cap {
                cut += v4 - cap;
            }
            if v6 > cap {
                cut += v6 - cap;
            }
            if err.is_empty() && v4 > 0 && a4 == 0 {
                err = format!("v4 清单 {v4} 条但内核生效 0 条（灌装静默失败）");
            }
            if err.is_empty() && i6 == 1 && v6 > 0 && a6 == 0 {
                err = format!("v6 清单 {v6} 条但内核生效 0 条（灌装静默失败）");
            }
            note = format!(
                "{}：清单 v4 {v4} / v6 {v6} 条 IP，上限 {cap} → 内核生效 v4 {a4} / v6 {a6} 条（聚合后）",
                self.backend_label(&effective)
            );
            if cut > 0 {
                note.push_str(&format!("，因上限被截掉 {cut} 条"));
            }
            if i6 == 0 {
                note.push_str("；v6 这条没动（没有可用 ip6tables）");
            }
        }
        // r155: 新后端灌装后摘旧版自家 eBPF 程序残留（先灌后摘，
        // 无漏放窗口；只摘 nora_ebpf）+ 清 state 文件
        {
            let detached = crate::legacy_ebpf::detach_ours();
            let _ = std::fs::remove_file(self.d("ipblk.ebpf.state"));
            if detached > 0 {
                self.log(&format!("已摘除旧版 eBPF 程序残留 {detached} 个（IP 层走 {effective}）"));
            }
        }
        let _ = std::fs::remove_file(self.d(".ipblk.counts.4"));
        let _ = std::fs::remove_file(self.d(".ipblk.counts.6"));
        if !app_err.is_empty() && !format!(" {err} ").contains(&format!(" {app_err} ")) {
            err = if err.is_empty() { app_err.to_string() } else { format!("{err} {app_err}") };
        }
        let ok = err.is_empty();
        // r175: 失败冷却戳 (sync_locked 读, 清单变了自动失效)
        if ok {
            let _ = std::fs::remove_file(self.d(".ipblk.failstamp"));
        } else {
            write_text(
                &self.d(".ipblk.failstamp"),
                &format!("{} {}\n", now_epoch(), cksum_file(&self.list_path())),
            );
        }
        if !ok {
            self.log(&format!(
                "IP 灌装失败 backend={} applied={} 原因：{}",
                self.backend_cached(),
                a4 + a6,
                if err.is_empty() { "未知" } else { &err }
            ));
        }
        let eff = self.app_rules_effective();
        let allow_uids: Vec<String> = eff.iter().filter(|(_, m)| m == "allow").map(|(u, _)| u.to_string()).collect();
        let block_uids: Vec<String> = eff.iter().filter(|(_, m)| m == "block").map(|(u, _)| u.to_string()).collect();
        let body = format!(
            "updated={}\nbackend={}\nmax={cap}\nipt6={i6}\nchain4={}\nchain6={}\nlist4={v4}\nlist6={v6}\ncap_dropped={cut}\napply_ok={}\napplied4={a4}\napplied6={a6}\napplied_total={}\napply_error={err}\nofficial4={}\nofficial6={}\nstate_class={}\nstate_text={}\napply_note={note}\nlist_hash={}\napp_sig={}\napp_allow_uids={}\napp_block_uids={}\nproxy_sig={}\nbox_mode={}\nproxy_uids={}\n",
            now_stamp(),
            effective,
            self.ipt_active(4),
            self.ipt_active(6),
            if ok { 1 } else { 0 },
            a4 + a6,
            self.ichain(4),
            self.ichain(6),
            self.state_class(),
            self.state_text(Some(a4 + a6)),
            cksum_file(&self.list_path()),
            self.app_sig(),
            allow_uids.join(","),
            block_uids.join(","),
            pe.sig(),
            pe.mode.word(),
            pe.uids.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(",")
        );
        write_atomic(&self.d("ipblk.apply"), &body);
        ok
    }
}

// ================= 代理旁路 / net =================

fn is_bogus_ip(ip: &str) -> bool {
    let low = ip.to_lowercase();
    if low.is_empty() {
        return true;
    }
    if low.contains(':') {
        if low == "::"
            || low == "::1"
            || low.starts_with("0:")
            || low.starts_with("fc")
            || low.starts_with("fd")
            || low.starts_with("ff")
            || ["fe8", "fe9", "fea", "feb"].iter().any(|p| low.starts_with(p))
            || low.starts_with("2001:db8:")
            || low.starts_with("64:ff9b::")
        {
            return true;
        }
        if let Some(m) = low.strip_prefix("::ffff:") {
            if m.contains('.') {
                return is_bogus_ip(m);
            }
            if ["7f", "a00:", "c0a8:", "a9fe:", "c612:", "c613:"].iter().any(|p| m.starts_with(p)) || m == "0:0" {
                return true;
            }
        }
        return false;
    }
    let o: Vec<i64> = low.split('.').map(|s| s.parse().unwrap_or(-1)).collect();
    if o.len() != 4 || o.iter().any(|v| *v < 0) {
        // 畸形 v4 按 shell 前缀表判：不命中前缀就不算 bogus
        return ["0.", "10.", "127.", "169.254.", "192.168.", "198.18.", "198.19.", "255."]
            .iter()
            .any(|p| low.starts_with(p));
    }
    let (a, b) = (o[0], o[1]);
    matches!(a, 0 | 10 | 127 | 255)
        || (a == 169 && b == 254)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && o[2] == 2)
        || (a == 198 && b == 51 && o[2] == 100)
        || (a == 203 && b == 0 && o[2] == 113)
        || (224..=255).contains(&a)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 172 && (16..=31).contains(&b))
}

impl Ctx {
    fn ip_bin(&self) -> Option<PathBuf> {
        self.which("ip").or_else(|| {
            let p = PathBuf::from("/system/bin/ip");
            is_exec(&p).then_some(p)
        })
    }
    fn upstreams(&self) -> Vec<String> {
        let u1 = std::env::var("IPBLOCK_UPSTREAM").ok().filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.cfg_or("IPBLOCK_UPSTREAM", "223.5.5.5"));
        let u2 = std::env::var("IPBLOCK_UPSTREAM2").ok().filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.cfg_or("IPBLOCK_UPSTREAM2", "119.29.29.29"));
        let mut out: Vec<String> = [u1, u2].into_iter().filter(|u| valid_ip(u)).collect();
        out.sort();
        out.dedup();
        out
    }
    fn net_domain(&self) -> String {
        std::env::var("IPBLK_NET_PROBE_DOMAIN").ok().filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ad.doubleclick.net".into())
    }
    fn net_get(&self, key: &str) -> String {
        kv_get_file(&self.d("ipblk.net"), key)
    }
    fn net_put(&self, key: &str, val: &str) {
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return;
        }
        let v: String = val.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        if self.net_get(key) == v {
            return;
        }
        let p = self.d("ipblk.net");
        let mut out = String::new();
        for line in read_lossy(&p).lines() {
            if !line.starts_with(&format!("{key}=")) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str(&format!("{key}={v}\n"));
        write_atomic(&p, &out);
    }
    fn net_verdict(&self) -> String {
        match self.net_get("net_bypass").as_str() {
            "on" => format!(
                "DNS 出口正常：解析从物理网络 {} 出去，绕开 tun；本轮另有 {} 个域名返回 198.18/0.0.0.0/127.x 假地址，已逐条剔除（规则只在建表期间挂着，跑完已拆）",
                self.net_get("net_egress"),
                parse_i64(&self.net_get("net_fake"))
            ),
            "fail" => format!(
                "解析出口异常：旁路没绕开代理出口（{}）；假地址已逐条剔除，redir-host 下被拦域名返回空解析属正常",
                self.net_get("net_note")
            ),
            "off" => "旁路已关（IPBLK_NET_BYPASS=0）：解析走系统默认出口，假地址/本机地址会被整条滤掉".into(),
            _ => "还没有跑过解析，当前是否被劫持未知".into(),
        }
    }
    fn dev_ip(&self, dev: &str) -> String {
        let Some(ipb) = self.ip_bin() else { return String::new() };
        let out = self.run(&ipb.to_string_lossy(), &["-4", "-o", "addr", "show", "dev", dev]).stdout;
        out.split_whitespace()
            .nth(3)
            .map(|s| s.split('/').next().unwrap_or("").to_string())
            .unwrap_or_default()
    }
    /// 物理网络探测 → (table, dev, gw, src)
    fn net_probe(&self) -> Option<(String, String, String, String)> {
        let ipb = self.ip_bin()?;
        let ipb_s = ipb.to_string_lossy().into_owned();
        let rules = self.run(&ipb_s, &["rule", "show"]).stdout;
        let mut tabs: Vec<String> = Vec::new();
        for line in rules.lines() {
            if let Some(idx) = line.find("lookup ") {
                let t = line[idx + 7..].split_whitespace().next().unwrap_or("").to_string();
                if !t.is_empty() && !tabs.contains(&t) {
                    tabs.push(t);
                }
            }
        }
        tabs.sort();
        tabs.push("main".into());
        for t in tabs {
            let out = self.run(&ipb_s, &["-4", "route", "show", "table", &t]).stdout;
            let Some(line) = out.lines().find(|l| l.split_whitespace().next() == Some("default")) else {
                continue;
            };
            let f: Vec<&str> = line.split_whitespace().collect();
            let get_after = |kw: &str| -> String {
                f.windows(2).find(|w| w[0] == kw).map(|w| w[1].to_string()).unwrap_or_default()
            };
            let dev = get_after("dev");
            if is_virt(&dev) {
                continue;
            }
            let gw = get_after("via");
            let src = self.dev_ip(&dev);
            return Some((t, dev, gw, src));
        }
        None
    }
    fn route_ok(&self, upstream: &str, mark: &str, dev: &str) -> bool {
        let Some(ipb) = self.ip_bin() else { return false };
        let out = self.run(&ipb.to_string_lossy(), &["route", "get", upstream, "mark", mark]).stdout;
        let first = out.lines().next().unwrap_or("");
        !first.is_empty() && first.contains(&format!("dev {dev}"))
    }
    fn net_table(&self) -> String {
        let Some(ipb) = self.ip_bin() else { return "5199".into() };
        for t in ["5199", "5299", "5399", "5499"] {
            if self.run(&ipb.to_string_lossy(), &["-4", "route", "show", "table", t]).stdout.trim().is_empty() {
                return t.into();
            }
        }
        "5199".into()
    }
    fn net_routes_off(&self) {
        let Some(ipb) = self.ip_bin() else { return };
        let ipb_s = ipb.to_string_lossy().into_owned();
        let t = self.net_get("net_table");
        if !["5199", "5299", "5399", "5499"].contains(&t.as_str()) {
            return;
        }
        let rules = self.run(&ipb_s, &["rule", "show"]).stdout;
        let has_rule = rules.lines().any(|l| l.contains(&format!("fwmark {NET_MARK}")) && l.contains(&format!("lookup {t}")));
        if !has_rule {
            let ups: Vec<String> = self.net_get("net_upstreams").split(',').map(|s| s.to_string()).collect();
            let routes = self.run(&ipb_s, &["-4", "route", "show", "table", &t]).stdout;
            let mut foreign = false;
            for line in routes.lines() {
                if let Some(first) = line.split_whitespace().next() {
                    let dst = first.split('/').next().unwrap_or("");
                    if !ups.iter().any(|u| u == dst) {
                        foreign = true;
                    }
                }
            }
            if foreign {
                self.log(&format!("fix54r2: 表 {t} 里有非本模块路由且无 fwmark 规则指向它，跳过 flush"));
                return;
            }
        }
        self.run(&ipb_s, &["-4", "route", "flush", "table", &t]);
        self.run(&ipb_s, &["-6", "route", "flush", "table", &t]);
    }
    fn net_vpns(&self) -> String {
        let Some(ipb) = self.ip_bin() else { return String::new() };
        let out = self.run(&ipb.to_string_lossy(), &["-o", "link", "show"]).stdout;
        let mut names = Vec::new();
        for line in out.lines() {
            if let Some(name) = line.split(':').nth(1) {
                let name = name.trim().split('@').next().unwrap_or("");
                if ["tun", "utun", "ppp", "wg", "clash", "vpn", "tap"].iter().any(|p| name.starts_with(p)) {
                    names.push(name.to_string());
                }
            }
        }
        if names.is_empty() {
            String::new()
        } else {
            format!("{} ", names.join(" "))
        }
    }
    /// 单域名真实解析探针（临时数据目录跑建表器 --refresh，30s 封顶）。
    fn probe_ip(&self, domain: &str) -> String {
        if domain.is_empty() || !domain.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            return String::new();
        }
        let Some(bin) = self.builder_bin() else { return String::new() };
        let pd = self.d(&format!(".netprobe.{}", std::process::id()));
        if std::fs::create_dir_all(&pd).is_err() {
            return String::new();
        }
        write_text(&pd.join("lists/blocklist.txt"), &format!("{domain}\n"));
        write_text(&pd.join("lists/whitelist.txt"), "");
        self.run_env(
            &bin.to_string_lossy(),
            &["-data", &pd.to_string_lossy(), "--refresh"],
            None,
            &[],
            Some(Duration::from_secs(30)),
        );
        let mut ip = String::new();
        for line in read_lossy(&pd.join("run/ipblock.list")).lines() {
            let mut it = line.splitn(2, '\t');
            if it.next() == Some("4") {
                ip = it.next().unwrap_or("").to_string();
                break;
            }
        }
        let _ = std::fs::remove_dir_all(&pd);
        ip
    }
    fn net_bypass_on(&self) -> bool {
        if self.cfg_or("IPBLK_NET_BYPASS", "1") != "1" {
            self.net_put("net_bypass", "off");
            self.net_put("net_note", "配置里关了旁路（IPBLK_NET_BYPASS=0）");
            return false;
        }
        let Some(ipb) = self.ip_bin() else {
            self.net_put("net_bypass", "fail");
            self.net_put("net_note", "没有 ip 命令，没法做策略路由");
            return false;
        };
        let ipb_s = ipb.to_string_lossy().into_owned();
        let ups = self.upstreams();
        let cnt = ups.len();
        let loc = ups.iter().filter(|u| u.starts_with("127.") || *u == "0.0.0.0" || *u == "::1").count();
        // 豁免规则先装（net_probe 失败也不能让 builder 查询被自家
        // 守护捕获记账/写负缓存，r152 统计污染 625 条）：mangle
        // OUTPUT 首位打 SELF|NET mark，NORA 链见 SELF 直接 RETURN，
        // 策略路由 fwmark 0x51b0/0xffff 仍命中低位。
        let (mut mkd, mut nd) = (0, 0);
        self.net_put("net_upstreams", &ups.join(","));
        for u in &ups {
            let bin = if u.contains(':') { "ip6tables" } else { "iptables" };
            if !self.has(bin) {
                continue;
            }
            for pr in ["udp", "tcp"] {
                self.ipt(bin, "nat", &["-D", "OUTPUT", "-d", u, "-p", pr, "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
                if self.ipt(bin, "nat", &["-I", "OUTPUT", "1", "-d", u, "-p", pr, "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]).ok() {
                    nd = 1;
                }
                self.ipt(bin, "mangle", &["-D", "OUTPUT", "-d", u, "-p", pr, "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "MARK", "--set-mark", NET_MARK]);
                self.ipt(bin, "mangle", &["-D", "OUTPUT", "-d", u, "-p", pr, "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "MARK", "--set-mark", "0x4e5051b0"]);
                if self.ipt(bin, "mangle", &["-I", "OUTPUT", "1", "-d", u, "-p", pr, "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "MARK", "--set-mark", "0x4e5051b0"]).ok() {
                    mkd = 1;
                }
            }
        }
        let Some((_tab_phys, dev, gw, src)) = self.net_probe() else {
            self.net_put("net_bypass", "fail");
            self.net_put("net_hijacked", "0");
            self.net_put("net_note", "找不到物理网络（可选旁路未建成，builder 豁免规则已装）");
            return false;
        };
        let tab = self.net_table();
        self.net_put("net_table", &tab);
        self.net_put("net_dev", &dev);
        let mut pref = String::new();
        let mut ok = false;
        let mut pi = String::new();
        if mkd != 1 && nd != 1 {
            self.net_put("net_bypass", "fail");
            self.net_put("net_note", "nat / mangle 都用不了，无法绕开代理");
            self.net_routes_off();
            self.net_put("net_dev", &dev);
            self.net_put("net_table", &tab);
            return false;
        }
        if loc == cnt && cnt > 0 {
            pi = self.probe_ip(&self.net_domain());
            ok = !pi.is_empty() && !is_bogus_ip(&pi);
        } else {
            let (mut r4, mut r6) = (0, 0);
            for u in &ups {
                if u.contains(':') {
                    if self.run(&ipb_s, &["-6", "route", "add", &format!("{u}/128"), "dev", &dev, "table", &tab]).ok() {
                        r6 += 1;
                    }
                } else if !gw.is_empty() {
                    if self.run(&ipb_s, &["-4", "route", "add", &format!("{u}/32"), "via", &gw, "dev", &dev, "onlink", "table", &tab]).ok() {
                        r4 += 1;
                    }
                } else if self.run(&ipb_s, &["-4", "route", "add", &format!("{u}/32"), "dev", &dev, "table", &tab]).ok() {
                    r4 += 1;
                }
            }
            if r4 == 0 && r6 == 0 {
                pi = self.probe_ip(&self.net_domain());
                ok = !pi.is_empty() && !is_bogus_ip(&pi);
            } else {
                let u4 = ups.iter().find(|u| !u.contains(':')).cloned().unwrap_or_else(|| ups.first().cloned().unwrap_or_default());
                for p in ["1000", "500", "100", "8000", "4000"] {
                    if !self.run(&ipb_s, &["rule", "add", "fwmark", &format!("{NET_MARK}/0xffff"), "lookup", &tab, "pref", p]).ok() {
                        continue;
                    }
                    if self.route_ok(&u4, NET_MARK, &dev) {
                        pi = self.probe_ip(&self.net_domain());
                        ok = true;
                        pref = p.into();
                        break;
                    }
                    pi = self.probe_ip(&self.net_domain());
                    if !pi.is_empty() && !is_bogus_ip(&pi) {
                        ok = true;
                        pref = p.into();
                        break;
                    }
                    self.run(&ipb_s, &["rule", "del", "pref", p]);
                }
            }
        }
        self.net_put("net_dev", &dev);
        self.net_put("net_table", &tab);
        self.net_put("net_gw", &gw);
        self.net_put("net_src", &src);
        self.net_put("net_nat", &nd.to_string());
        self.net_put("net_mark", &mkd.to_string());
        self.net_put("net_pref", &pref);
        if ok {
            self.net_put("net_bypass", "on");
            self.net_put("net_hijacked", "0");
            self.net_put("net_active", "1");
            let eg = if !pref.is_empty() {
                format!("{dev}（表 {tab} / pref {pref}）")
            } else {
                format!("{dev}（nat 前置）")
            };
            self.net_put("net_egress", &eg);
            self.net_put("net_note", "-");
            self.log(&format!("代理旁路：DNS 从 {dev} 出去（{eg}，nat={nd} mark={mkd}），探针 {}→{pi}", self.net_domain()));
            return true;
        }
        self.net_bypass_off();
        self.net_put("net_bypass", "fail");
        self.net_put("net_hijacked", "1");
        self.net_put("net_active", "0");
        self.net_put("net_egress", "仍走代理（没有一条物理出口生效）");
        self.net_put(
            "net_note",
            &format!("nat/mangle/策略路由都挂了，仍然拿到假地址（{}→{}）", self.net_domain(), if pi.is_empty() { "无应答" } else { &pi }),
        );
        self.log("代理旁路：全部尝试失败，DNS 仍被代理劫持");
        false
    }
    fn net_bypass_off(&self) {
        let Some(ipb) = self.ip_bin() else { return };
        let ipb_s = ipb.to_string_lossy().into_owned();
        let rec_tab = self.net_get("net_table");
        loop {
            let rules = self.run(&ipb_s, &["rule", "show"]).stdout;
            let Some(line) = rules.lines().find(|l| l.contains(&format!("fwmark {NET_MARK}"))) else { break };
            let pr = line.split(':').next().unwrap_or("").trim().to_string();
            let lk = line
                .find("lookup ")
                .map(|i| line[i + 7..].split_whitespace().next().unwrap_or("").to_string())
                .unwrap_or_default();
            let allowed = if ["5199", "5299", "5399", "5499"].contains(&rec_tab.as_str()) {
                lk == rec_tab
            } else {
                ["5199", "5299", "5399", "5499"].contains(&lk.as_str())
            };
            if !allowed || pr.is_empty() || !is_digits(&pr) {
                break;
            }
            if !self.run(&ipb_s, &["rule", "del", "pref", &pr]).ok() {
                break;
            }
        }
        self.net_routes_off();
        for bin in ["iptables", "ip6tables"] {
            if !self.has(bin) {
                continue;
            }
            for tbl in ["nat", "mangle"] {
                loop {
                    let out = self.ipt(bin, tbl, &["-S", "OUTPUT"]).stdout;
                    let mut n = 0usize;
                    let mut hit = None;
                    for line in out.lines() {
                        let f: Vec<&str> = line.split_whitespace().collect();
                        if f.len() >= 2 && f[0] == "-A" && f[1] == "OUTPUT" {
                            n += 1;
                            if line.contains("--dport 53") && line.contains("--uid-owner 0") && line.contains("-d ") {
                                if (tbl == "nat" && line.trim_end().ends_with("-j RETURN"))
                                    || (tbl == "mangle" && line.contains("-j MARK") && (line.contains("51b0") || line.contains("20912")))
                                {
                                    hit = Some(n);
                                    break;
                                }
                            }
                        }
                    }
                    let Some(num) = hit else { break };
                    if !self.ipt(bin, tbl, &["-D", "OUTPUT", &num.to_string()]).ok() {
                        break;
                    }
                }
            }
        }
        self.net_put("net_active", "0");
    }
    /// 假地址兜底过滤：清单 + ipcache 剔 bogus，mtime+size 戳防每分钟重写。
    fn net_filter(&self) {
        let lf = self.list_path();
        let cf = self.d("ipcache.tsv");
        let sig = format!("{}|{}", file_sig(&lf), file_sig(&cf));
        let stamp = self.d(".netfilter.stamp");
        if read_lossy(&stamp).trim() == sig && !self.net_get("net_fake").is_empty() {
            return;
        }
        let mut fd = 0i64;
        let mut cfd = 0i64;
        if lf.is_file() && std::fs::metadata(&lf).map(|m| m.len()).unwrap_or(0) > 0 {
            let mut out = String::new();
            for line in read_lossy(&lf).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if line.starts_with('#') || f.is_empty() {
                    out.push_str(line);
                    out.push('\n');
                    continue;
                }
                if f.len() < 2 || is_bogus_ip(f[1]) {
                    fd += 1;
                    continue;
                }
                out.push_str(&format!("{}\t{}\n", f[0], f[1]));
            }
            if out != read_lossy(&lf) {
                write_atomic(&lf, &out);
            }
        }
        if cf.is_file() && std::fs::metadata(&cf).map(|m| m.len()).unwrap_or(0) > 0 {
            let now = now_epoch();
            let mut out = String::new();
            for line in read_lossy(&cf).lines() {
                let f: Vec<&str> = line.split('\t').collect();
                if line.starts_with('#') || f.len() < 2 {
                    out.push_str(line);
                    out.push('\n');
                    continue;
                }
                let ip = f[1];
                if ip == "0.0.0.0" || ip == "::" {
                    let eqt = f.get(2).copied().unwrap_or("");
                    if is_digits(eqt) && parse_i64(eqt) <= now {
                        cfd += 1;
                        continue;
                    }
                    out.push_str(line);
                    out.push('\n');
                    continue;
                }
                if is_bogus_ip(ip) {
                    cfd += 1;
                    continue;
                }
                out.push_str(line);
                out.push('\n');
            }
            if out != read_lossy(&cf) {
                write_atomic(&cf, &out);
            }
        }
        self.net_put("net_fake", &fd.to_string());
        self.net_put("net_fake_cache", &cfd.to_string());
        write_text(&stamp, &format!("{}|{}\n", file_sig(&lf), file_sig(&cf)));
        if fd > 0 {
            self.log(&format!("过滤假地址：清单里剔掉 {fd} 条（缓存 {cfd} 条）"));
        }
    }
    pub fn netcheck(&self) -> i32 {
        let bin = self.builder_bin().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "missing".into());
        let pd = self.net_domain();
        println!("ipblk-netcheck 解析链路自检");
        println!("建表器：{bin}");
        match self.ip_bin() {
            Some(p) => println!("ip 命令：{}", p.display()),
            None => println!("ip 命令：缺失（旁路不可用）"),
        }
        println!("虚拟接口：{}", self.net_vpns());
        match self.net_probe() {
            Some((t, dev, gw, _)) => println!("物理网络：dev={dev} table={t} gw={gw}"),
            None => println!("物理网络：没找到（可能全部流量都被代理接管）"),
        }
        println!("上游：{} ", self.upstreams().join(" "));
        self.net_bypass_off();
        let d = self.probe_ip(&pd);
        let db = if is_bogus_ip(&d) { 1 } else { 2 };
        println!(
            "不带旁路解析 {pd} → {}{}",
            if d.is_empty() { "（没解析到）" } else { &d },
            if db == 1 { "   ← 假地址/不可路由：查询被代理劫持" } else { "" }
        );
        self.net_bypass_on();
        let b = self.probe_ip(&pd);
        let bb = if is_bogus_ip(&b) { 1 } else { 2 };
        self.net_put("net_probe_direct", &d);
        self.net_put("net_probe_bypass", &b);
        self.net_put("net_probe_domain", &pd);
        println!(
            "带旁路解析   {pd} → {}{}",
            if b.is_empty() { "（没解析到）" } else { &b },
            if bb == 2 { "   ← 真实地址：旁路生效" } else { "" }
        );
        let nb = self.net_get("net_bypass");
        let nd = self.net_get("net_dev");
        let nt = self.net_get("net_table");
        println!(
            "旁路状态：{}{}",
            if nb.is_empty() { "未知" } else { &nb },
            if nd.is_empty() { String::new() } else { format!("（dev={nd} table={nt}）") }
        );
        let note = self.net_get("net_note");
        if !note.is_empty() && note != "-" {
            println!("旁路备注：{note}");
        }
        if db == 1 && bb == 2 {
            println!("结论：代理确实会劫持解析，旁路有效——正式建表会走旁路。");
        } else if db == 2 && bb == 2 {
            println!("结论：现在解析结果本来就是真实地址（代理可能没劫持 DNS，或 fake-ip 已关）。");
        } else {
            println!("结论：代理已切到 redir-host，被拦域名直接返回空解析（NXDOMAIN，这里显示「没解析到」），");
            println!("不再返回 198.18 假地址；代码里的 fake-ip 判断只作为旧模式兼容保留，零星 8 个属残留，不影响建表。");
        }
        let keep = (
            self.net_get("net_bypass"),
            self.net_get("net_hijacked"),
            self.net_get("net_egress"),
            self.net_get("net_note"),
            self.net_get("net_pref"),
        );
        self.net_bypass_off();
        self.net_put("net_bypass", &keep.0);
        self.net_put("net_hijacked", &keep.1);
        self.net_put("net_egress", &keep.2);
        self.net_put("net_note", &keep.3);
        self.net_put("net_pref", &keep.4);
        println!("（自检结束，探路规则与临时文件都已清掉）");
        0
    }
}
fn is_virt(dev: &str) -> bool {
    dev.is_empty()
        || ["tun", "utun", "ppp", "wg", "vpn", "tap", "clash", "dummy", "ip6tnl", "sit", "gre", "erspan"]
            .iter()
            .any(|p| dev.starts_with(p))
        || dev.contains("tun")
}

// ================= sync / fallback / doh 合并 =================

impl Ctx {
    fn doh_merge(&self) {
        let df = self.d("doh.cache");
        let lf = self.list_path();
        if !df.is_file() || std::fs::metadata(&df).map(|m| m.len()).unwrap_or(0) == 0 || !lf.is_file() {
            return;
        }
        let sig = format!("{}|{}", file_sig(&df), file_sig(&lf));
        let stamp = self.d(".dohmerge.stamp");
        if read_lossy(&stamp).trim() == sig {
            return;
        }
        let now = now_epoch();
        let list_text = read_lossy(&lf);
        let mut lines = list_text.lines();
        let head = lines.next().unwrap_or("").to_string();
        let mut set: std::collections::BTreeSet<String> = lines.map(|s| s.to_string()).collect();
        for line in read_lossy(&df).lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 3 && f[0] == "b" && parse_i64(f[2]) > now {
                let ip = f[1];
                if !ip.is_empty()
                    && ip.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                    && !ip.contains(":::")
                    && !ip.contains("..")
                {
                    set.insert(format!("{}\t{}", if ip.contains(':') { 6 } else { 4 }, ip));
                }
            }
        }
        let mut out = head;
        out.push('\n');
        for l in &set {
            out.push_str(l);
            out.push('\n');
        }
        if !out.is_empty() && out != list_text {
            write_atomic(&lf, &out);
        }
        write_text(&stamp, &format!("{}|{}\n", file_sig(&df), file_sig(&lf)));
    }
    fn fallback_reason(&self) -> String {
        read_lossy(&self.d("ipblock.fallback")).lines().next().unwrap_or("").trim_end_matches('\r').to_string()
    }
    fn fallback_clear(&self) {
        let _ = std::fs::remove_file(self.d("ipblock.fallback"));
    }
    fn fallback(&self, why: &str) {
        if !self.enabled2() {
            return;
        }
        let why: String = why.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        let prev = self.fallback_reason();
        write_text(&self.d("ipblock.fallback"), &format!("{why}\n"));
        self.rules_off();
        self.ipt_off_all();
        self.app_sync();
        if prev != why {
            self.log(&format!("IP 拦截回落状态：{why}（档位保持 2 未改写，443 由 quic_guard 回落拒绝兜底）"));
        }
    }
    fn sync_locked(&self) -> bool {
        if !self.master_enabled() {
            self.app_off();
            self.rules_off();
            self.ipt_off_all();
            return true;
        }
        self.doh_merge();
        self.app_sync();
        if !self.enabled2() {
            self.rules_off();
            self.ipt_off_all();
            self.app_sync();
            return true;
        }
        let bk = self.backend();
        if bk == "none" {
            self.app_sync();
            self.fallback(&format!(
                "无可用后端（{}）：IP 层降级，UDP443 由守护 QUIC 解析兜底，档位保持 2",
                self.backend_all_why()
            ));
            return true;
        }
        self.fallback_clear();
        let ap = kv_map_file(&self.d("ipblk.apply"));
        let last_hash = ap.get("list_hash").cloned().unwrap_or_default();
        let bk_last = ap.get("backend").cloned().unwrap_or_default();
        let cap_last = ap.get("max").cloned().unwrap_or_default();
        let ap_class = ap.get("state_class").cloned().unwrap_or_default();
        let ap_tot = parse_i64(ap.get("applied_total").map(|s| s.as_str()).unwrap_or(""));
        let ap_ok = ap.get("apply_ok").cloned().unwrap_or_default();
        let ap_app = ap.get("app_sig").cloned().unwrap_or_default();
        let sc_last = read_lossy(&self.d("ipblk.scope")).lines().next().unwrap_or("").trim().to_string();
        let cap = self.max();
        let list_n = self.list_total();
        let mut healthy = true;
        if list_n > 0 && (ap_tot <= 0 || ap_ok != "1") {
            healthy = false;
        }
        if matches!(ap_class.as_str(), "off" | "error" | "applying") {
            healthy = false;
        }
        if bk != bk_last {
            self.log(&format!("后端切换 {} -> {bk}，强制重灌", if bk_last.is_empty() { "none" } else { &bk_last }));
            let _ = std::fs::remove_file(self.d(".ipblk.counts.4"));
            let _ = std::fs::remove_file(self.d(".ipblk.counts.6"));
        }
        let app_sig = self.app_sig();
        // r154: proxy 三认签名进 sync 签名——Box 换 uid/切 TPROXY/
        // 核心上下线都触发重灌（豁免头跟随），不等 refresh
        let proxy_sig = self.proxy_exempt().sig();
        let ap_proxy = ap.get("proxy_sig").cloned().unwrap_or_default();
        let sy_sig = format!(
            "{}|{bk}|{SCOPE}|{cap}|{}|{}|{ap_tot}|{app_sig}|{proxy_sig}",
            file_sig(&self.list_path()),
            self.ichain(4),
            self.ichain(6)
        );
        let sy_stamp = self.d(".ipblk.syncstamp");
        let now = now_epoch();
        if healthy && bk == bk_last && SCOPE == sc_last && cap.to_string() == cap_last && sy_stamp.is_file() {
            let text = read_lossy(&sy_stamp);
            let mut it = text.splitn(2, ' ');
            let at = parse_i64(it.next().unwrap_or(""));
            let prev = it.next().unwrap_or("").trim();
            if prev == sy_sig && now > 0 && (0..600).contains(&(now - at)) {
                return true;
            }
        }
        let now_hash = cksum_file(&self.list_path());
        let rs = self.rules_state(4);
        let mut rs6 = 1;
        if self.ipt6_cached() && self.ipt_total_fam(6) > 0 {
            rs6 = self.rules_state(6);
        }
        if healthy
            && now_hash == last_hash
            && rs == 1
            && rs6 == 1
            && SCOPE == sc_last
            && bk == bk_last
            && cap.to_string() == cap_last
            && app_sig == ap_app
            && proxy_sig == ap_proxy
        {
            write_text(&sy_stamp, &format!("{now} {sy_sig}\n"));
            return true;
        }
        // r175: iptables慢后端失败冷却180s + daemon apply让路。
        // 旧版失败无backoff, ensure每15s重灌7742条与daemon
        // apply抢锁自激 (诊断1713)。ipset/nft不走冷却。
        // r196: 自研直写(kernel/xkernel)是原子整表替换且持
        // xtables.lock, 同样不让路/不冷却——诊断0005 直写撞
        // EAGAIN 回退分桶后, 恢复重灌被 daemon apply 让路+
        // refresh 拖住, 面板长期停在分桶。只剩慢分桶让路。
        if bk == "iptables" {
            let renv = self.d("rules.env");
            if kv_get_file(&renv, "reason") == "applying"
                && now_epoch() - parse_i64(&kv_get_file(&renv, "at")) < 300
            {
                let stamp = self.d(".ipblk.defer.stamp");
                let last = parse_i64(&read_lossy(&stamp));
                if now_epoch() - last >= 60 {
                    write_text(&stamp, &format!("{}\n", now_epoch()));
                    self.log("daemon apply 进行中，IP 灌装让路下轮重试");
                }
                return false;
            }
            let fs = self.d(".ipblk.failstamp");
            let text = read_lossy(&fs);
            let mut it = text.split_whitespace();
            let fat = parse_i64(it.next().unwrap_or(""));
            let fhash = it.next().unwrap_or("");
            if fat > 0
                && now_epoch() - fat < 180
                && fhash == cksum_file(&self.list_path())
            {
                return false;
            }
        }
        let ap_rc = self.apply_inner();
        let ap_tot2 = parse_i64(&kv_get_file(&self.d("ipblk.apply"), "applied_total"));
        if self.list_total() > 0 && ap_tot2 <= 0 {
            self.log(&format!("sync 灌装后 applied=0 backend={bk} rc={}（如实 error，下轮重试）", if ap_rc { 0 } else { 1 }));
            let cls2 = kv_get_file(&self.d("ipblk.apply"), "state_class");
            let err2 = kv_get_file(&self.d("ipblk.apply"), "apply_error");
            if !err2.is_empty() {
                self.log(&format!("sync 灌装失败原因：{err2}"));
            } else if cls2 != "error" {
                self.apply_mark("error", &format!("IP 层灌装失败 applied=0 backend={bk}（下轮 tick 自动重试）"));
            }
            return false;
        }
        if !ap_rc {
            return false;
        }
        write_text(&self.d("ipblk.scope"), &format!("{SCOPE}\n"));
        let new_hash = cksum_file(&self.list_path());
        let ap_path = self.d("ipblk.apply");
        if ap_path.is_file() {
            let mut out = String::new();
            for line in read_lossy(&ap_path).lines() {
                if !line.starts_with("list_hash=") {
                    out.push_str(line);
                    out.push('\n');
                }
            }
            out.push_str(&format!("list_hash={new_hash}\n"));
            write_atomic(&ap_path, &out);
        }
        let sy_sig2 = format!(
            "{}|{bk}|{SCOPE}|{cap}|{}|{}|{ap_tot2}|{}|{}",
            file_sig(&self.list_path()),
            self.ichain(4),
            self.ichain(6),
            self.app_sig(),
            self.proxy_exempt().sig()
        );
        write_text(&sy_stamp, &format!("{} {sy_sig2}\n", now_epoch()));
        true
    }
    /// sync 单飞锁：等最多约 10s；对方灌装中返回 None。
    /// r175: 活着的自家 owner 不再因 age>180 强回收——vivo
    /// 灌装 legit 超180s, 强回收放第二个 sync 并发灌装互
    /// 相 flush 暂存链 (诊断1654/1713 锁风暴主因之一)。
    /// 只回收死/身份不符/age>900 的锁。
    fn acquire_sync_lock(&self) -> Option<String> {
        let lock = self.d("ipblk.sync.lock");
        let tok = format!("{}-{}", std::process::id(), now_epoch());
        let mut waited = 0;
        loop {
            if std::fs::create_dir(&lock).is_ok() {
                break;
            }
            let owner = read_lossy(&lock.join("owner"));
            let spid: i32 = owner.split('-').next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let age = now_epoch() - mtime_epoch(&lock);
            let cmd = if spid > 0 { proc_cmdline_str(spid) } else { String::new() };
            let own = cmd.contains("ipblk.sh") || cmd.contains("adblock.sh") || cmd.contains("nora-adblockd");
            // r178: owner 空窗 (create_dir 后未写 owner) 锁龄<30
            // 视为 busy 不偷锁; 活着的自家 owner 不按 age 回收
            // (慢灌装>900s 被第二路并发 flush 暂存链形态)。
            if (spid == 0 && age >= 30) || (spid > 0 && (!pid_alive(spid) || !own)) {
                self.log(&format!("sync 锁回收 owner_pid={spid} age={age}s"));
                let _ = std::fs::remove_dir_all(&lock);
                continue;
            }
            if waited >= 20 {
                let stamp = self.d(".ipblk.syncbusy.stamp");
                let last = parse_i64(&read_lossy(&stamp));
                let now = now_epoch();
                if now - last >= 60 || now < last {
                    write_text(&stamp, &format!("{now}\n"));
                    self.log(&format!("sync 对方灌装中 owner_pid={spid} age={age}s，本轮跳过下轮重试"));
                }
                return None;
            }
            std::thread::sleep(Duration::from_millis(500));
            waited += 1;
        }
        write_text(&lock.join("owner"), &format!("{tok}\n"));
        Some(tok)
    }
    fn release_sync_lock(&self, tok: &str) {
        let lock = self.d("ipblk.sync.lock");
        if read_lossy(&lock.join("owner")).trim() == tok {
            let _ = std::fs::remove_dir_all(&lock);
        }
    }
    pub fn sync(&self) -> bool {
        let Some(tok) = self.acquire_sync_lock() else {
            return true; // 对方灌装中不报失败触发重试风暴
        };
        let rc = self.sync_locked();
        self.release_sync_lock(&tok);
        rc
    }
}

// ================= due / ensure / tick / boot =================

impl Ctx {
    fn due(&self) -> bool {
        if self.list_total() <= 0 {
            return true;
        }
        // r193 诊断2240: 清单塌到种子 1009 且从未 refresh 过
        // (last_refresh_epoch=0, kind=restore), 旧口径 state=
        // running + 900s 防抖把开机刷新跳过, 塌陷挂到下个周期。
        // 塌陷且没刷新证据时立刻到期; 真刷新过仍走防抖/退避。
        if self.list_total() < 2000
            && parse_i64(&self.build_field("last_refresh_epoch")) <= 0
        {
            return true;
        }
        if self.build_field("note") == "no_cache" {
            return true;
        }
        let mut iv: i64 = self.cfg_or("IPBLOCK_INTERVAL_H", "2").parse().unwrap_or(2);
        if iv < 1 {
            iv = 1;
        }
        let le_raw = self.build_field("last_epoch");
        if !is_digits(&le_raw) {
            return true;
        }
        let le = parse_i64(&le_raw);
        // r154: 名单 mtime 触发加 15 分钟防抖。旧版云端更新落在
        // refresh 进行中时 blocklist mtime>last_epoch，本轮刚结束
        // 下一 tick 立刻再跑一轮满预算；新域名 DNS 层即时生效，
        // IP 层晚 15 分钟无感。清单为空仍由 list_total<=0 立即触发。
        if now_epoch() - le < 900 {
            return false;
        }
        for f in [
            self.listdir.join("blocklist.txt"),
            self.d("user_blocklist.txt"),
            self.listdir.join("whitelist.txt"),
            self.d("user_whitelist.txt"),
            self.d("safety_whitelist.txt"),
            self.d("app_allow_domains.txt"),
            self.listdir.join("allow_wildcard.txt"),
        ] {
            let mt = mtime_epoch(&f);
            if mt > le && f.is_file() {
                return true;
            }
        }
        now_epoch() - le >= iv * 3600
    }
    fn ensure_off_once(&self, stamp_val: &str) {
        let stamp = self.d(".ipblk.offstamp");
        let text = read_lossy(&stamp);
        let mut it = text.split_whitespace();
        let prev = it.next().unwrap_or("");
        let at = parse_i64(it.next().unwrap_or(""));
        let now = now_epoch();
        let cls = kv_get_file(&self.d("ipblk.apply"), "state_class");
        if prev == stamp_val && cls == "off" && now > 0 && (0..3600).contains(&(now - at)) {
            return;
        }
        if !self.ipt_lock_ok() {
            return;
        }
        self.rules_off();
        self.ipt_off_all();
        write_text(&stamp, &format!("{stamp_val} {now}\n"));
    }
    /// r215 诊断1550: 首开窗口 (watchdog 落戳 180s) 内不灌 IP 层。
    /// 诊断1550 IP 灌装 15:49:10-59 与 Box 自启/首开抖音搜索
    /// 全程重叠 (builder restore 两轮); r213 只延了 daemon 的
    /// converge/sync, boot()/ensure() 本体没延。窗口后 tick/
    /// converge 自动补灌; 手动 refresh 不走此门。
    fn first_open_deferred(&self) -> bool {
        let until = parse_i64(&read_lossy(&self.d(".first_open_until")));
        until > now_epoch()
    }
    pub fn ensure(&self) -> bool {
        if !self.master_enabled() {
            self.app_off();
            self.ensure_off_once("off");
            if self.quicguard_get("guard") != "0" || self.quicguard_get("doq") != "0" {
                self.quicguard_put(0, "总开关关：IP 层与 443 守护链已清", 0, 0);
            }
            return true;
        }
        self.app_sync();
        if !self.enabled2() {
            self.ensure_off_once(&self.mode().to_string());
            return true;
        }
        if self.first_open_deferred() {
            self.log("首开窗口：IP 灌装延后 (r215, 窗口后 tick 自动补)");
            return true;
        }
        // r154: refresh 进行中跳过 restore 触发（builder 锁本会
        // deferred，但每分钟 spawn+日志纯浪费）；refresh 结束
        // 本就会按新名单重建并 sync。
        let refreshing = {
            let rp: i32 = read_lossy(&self.d("ipblk.refresh.pid")).trim().parse().unwrap_or(0);
            rp > 0 && pid_is_worker(rp)
        };
        if self.list_ready() && !refreshing {
            for w in [
                self.d("safety_whitelist.txt"),
                self.d("user_whitelist.txt"),
                self.d("app_allow_domains.txt"),
                self.listdir.join("whitelist.txt"),
            ] {
                if w.is_file() && mtime_epoch(&w) > mtime_epoch(&self.list_path()) {
                    self.builder("--restore");
                    break;
                }
            }
        }
        let mut was_empty = false;
        if (!self.list_ready() || self.list_total() <= 0) && !refreshing {
            was_empty = true;
            self.builder("--restore");
        }
        if was_empty && self.domain_base() > 0 {
            self.refresh();
        }
        self.net_filter();
        if kv_get_file(&self.d("ipblk.apply"), "state_class") == "off" {
            self.apply_mark("applying", "IP 层灌装中（applying）");
        }
        let rc = self.sync();
        let tot = parse_i64(&kv_get_file(&self.d("ipblk.apply"), "applied_total"));
        if !rc || tot <= 0 {
            self.log(&format!(
                "ensure 灌装未完成 rc={} applied={tot} backend={}",
                if rc { 0 } else { 1 },
                self.backend_cached()
            ));
            let cls = kv_get_file(&self.d("ipblk.apply"), "state_class");
            let err = kv_get_file(&self.d("ipblk.apply"), "apply_error");
            if !err.is_empty() {
                self.log(&format!("ensure 灌装失败原因：{err}"));
            } else if matches!(cls.as_str(), "applying" | "off" | "error" | "") {
                self.apply_mark(
                    "error",
                    &format!("IP 层灌装失败 rc={} applied={tot}（下轮 tick 自动重试）", if rc { 0 } else { 1 }),
                );
            }
            return false;
        }
        true
    }
    fn tick(&self) -> bool {
        if !self.master_enabled() {
            self.app_off();
            self.quic_guard(true);
            return true;
        }
        self.quic_guard(true);
        let rc = self.ensure();
        if !self.enabled2() {
            return rc;
        }
        if self.d("ipblk.refresh").is_file() || self.due() {
            let (ok, _) = self.refresh();
            if ok {
                let _ = std::fs::remove_file(self.d("ipblk.refresh"));
            }
        }
        true
    }
    fn empty_retry(&self) {
        let mk = self.d("ipblk.lastretry");
        let now = now_epoch();
        let last = parse_i64(&read_lossy(&mk));
        if now - last >= 300 {
            let (_, out) = self.refresh();
            if out.contains("refresh_started=1") {
                write_text(&mk, &format!("{now}\n"));
                self.log("清单空/解析还没跑过：5 分钟重试一轮解析");
            }
        }
    }
    /// r183: refresh 熔断且清单塌陷时退避短重试（见
    /// abort_retry_due）。戳 .ipblk.abortretry 存 "count last"，
    /// 间隔 300s 翻倍封顶 3600s；note 恢复正常即清戳。
    fn abort_retry(&self) {
        if !self.enabled2() {
            return;
        }
        let stamp = self.d(".ipblk.abortretry");
        let note = self.build_field("last_refresh_note");
        let epoch = parse_i64(&self.build_field("last_refresh_epoch"));
        let now = now_epoch();
        if !abort_retry_due(&note, epoch, self.list_total(), now) {
            if !matches!(
                note.as_str(),
                "dns_egress_dead_abort" | "dns_block_hijack_abort" | "dns_mass_fail_abort"
            ) && stamp.is_file()
            {
                let _ = std::fs::remove_file(&stamp);
            }
            return;
        }
        let text = read_lossy(&stamp);
        let mut it = text.split_whitespace();
        let count = parse_i64(it.next().unwrap_or(""));
        let last = parse_i64(it.next().unwrap_or(""));
        if last > 0 && now - last < abort_retry_interval(count) {
            return;
        }
        let (_, out) = self.refresh();
        if out.contains("refresh_started=1") {
            write_text(&stamp, &format!("{} {now}\n", count + 1));
            self.log(&format!(
                "IP refresh 熔断（{note}）清单塌陷 {} 条：退避短重试第 {} 次",
                self.list_total(),
                count + 1
            ));
        }
    }
    pub fn tick_wrap(&self) -> bool {
        if !self.master_enabled() {
            self.app_off();
            self.quic_guard(true);
            return true;
        }
        let lock = self.d("nora_tick.lock");
        let tok = format!("{}-{}", std::process::id(), now_epoch());
        if std::fs::create_dir(&lock).is_err() {
            let owner = read_lossy(&lock.join("owner"));
            let pid: i32 = owner.split('-').next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let age = now_epoch() - mtime_epoch(&lock);
            if !pid_alive(pid) || age > 600 {
                let _ = std::fs::remove_dir_all(&lock);
                if std::fs::create_dir(&lock).is_err() {
                    return true;
                }
            } else {
                return true;
            }
        }
        write_text(&lock.join("owner"), &format!("{tok}\n"));
        let rc = self.tick();
        if matches!(self.state_class().as_str(), "idle" | "empty") {
            self.empty_retry();
        } else {
            // r183: 清单非空但 refresh 熔断塌陷（诊断2027
            // list=1009）empty_retry 不触发，退避短重试兜底。
            self.abort_retry();
        }
        self.quic_guard(true);
        if read_lossy(&lock.join("owner")).trim() == tok {
            let _ = std::fs::remove_dir_all(&lock);
        }
        rc
    }
    pub fn boot(&self) -> bool {
        self.quic_residue_clean();
        if !self.master_enabled() {
            self.app_off();
            self.probe_residue_clean();
            self.rules_off();
            self.ipt_off_all();
            self.quicguard_put(0, "总开关关：开机不装 IP 层/443 链", 0, 0);
            return true;
        }
        self.probe_residue_clean();
        self.ensure();
        self.quic_guard(false);
        if self.first_open_deferred() {
            return true;
        }
        let cls = self.state_class();
        if cls == "idle" || cls == "empty" || self.due() {
            self.log(&format!("开机：立刻跑一轮解析（当前 {cls}）"));
            self.refresh();
        } else {
            self.log(&format!("开机：缓存可用，跳过上游查询（当前 {cls}）"));
            self.apply();
        }
        self.quic_guard(false);
        true
    }
}

// ================= 443 / DoQ 守护链 =================

impl Ctx {
    fn doq_precheck_ok(&self) -> (bool, String) {
        let stamp = self.d(".doq_precheck");
        let now = now_epoch();
        if stamp.is_file() {
            let text = read_lossy(&stamp);
            let mut it = text.splitn(3, ' ');
            let at = parse_i64(it.next().unwrap_or(""));
            let res = it.next().unwrap_or("").to_string();
            let why = it.next().unwrap_or("").trim().to_string();
            if now > 0 && (0..120).contains(&(now - at)) {
                return (res == "ok", if why.is_empty() { "-".into() } else { why });
            }
        }
        let mut res = "ok";
        let mut why = "-".to_string();
        if self.has("settings") {
            let pm = self.run("settings", &["get", "global", "private_dns_mode"]).stdout.trim().to_string();
            if pm == "hostname" {
                let pd = self
                    .run("settings", &["get", "global", "private_dns_specifier"])
                    .stdout
                    .trim()
                    .trim_end_matches('.')
                    .to_string();
                if !pd.is_empty() && pd != "null" {
                    let in_list = |p: &Path| -> bool {
                        read_lossy(p).lines().any(|l| {
                            let d = l.split('#').next().unwrap_or("");
                            let d: String = d.chars().filter(|c| !matches!(c, ' ' | '\t' | '\r')).collect();
                            let d = d.strip_prefix('!').unwrap_or(&d);
                            !d.is_empty() && (d == pd || pd.ends_with(&format!(".{d}")))
                        })
                    };
                    if in_list(&self.d("user_whitelist.txt")) || in_list(&self.d("safety_whitelist.txt")) {
                        why = format!("系统私人 DNS {pd} 在放行表");
                    } else {
                        for f in [self.d("doh_hosts.txt"), self.listdir.join("blocklist.txt"), self.d("user_blocklist.txt")] {
                            if in_list(&f) {
                                res = "blocked";
                                why = format!("系统私人 DNS {pd} 在拦截表，DoQ 拒绝不装防断网");
                                break;
                            }
                        }
                    }
                }
            }
        }
        if now > 0 {
            write_text(&stamp, &format!("{now} {res} {why}\n"));
        }
        (res == "ok", why)
    }
    pub fn quic_guard(&self, fast: bool) {
        if !self.ipt_lock_ok() {
            return;
        }
        let m = self.mode();
        let run = if fast { self.daemon_up_fast() } else { self.daemon_up() };
        if m != 0 && self.master_enabled() && self.backend_cached() == "none" {
            for fam in [4, 6] {
                if self.has(ipt_bin(fam)) {
                    self.ipt_drop(ipt_bin(fam), guard_chain(fam));
                    self.ipt_drop(ipt_bin(fam), doq_chain(fam));
                }
            }
            self.quicguard_put(
                0,
                &format!("无可用内核后端（{}）：IP 层降级，UDP443 由守护 QUIC 解析兜底", self.backend_all_why()),
                0,
                0,
            );
            return;
        }
        let (mut want, mut note) = match m {
            0 => (0, "档位 0：不拦 UDP 443".to_string()),
            1 => {
                if run {
                    (0, "档位 1：守护在跑，UDP 443 由守护拒绝".into())
                } else {
                    (1, "档位 1 而守护没在跑：模块自己在内核侧拒绝 UDP 443，让 App 回 TCP".into())
                }
            }
            _ => {
                let mut ap = parse_i64(&kv_get_file(&self.d("ipblk.apply"), "applied_total"));
                if ap == 0 {
                    for fam in [4, 6] {
                        let act = self.ipt_active(fam);
                        if !act.is_empty() {
                            ap += self.ipt_count(ipt_bin(fam), &act);
                        }
                    }
                }
                if run {
                    (0, format!("档位 2：守护在跑，UDP 443 由守护解析 Initial 判定（IP 层生效 {ap} 条），不全拒"))
                } else if ap > 0 {
                    (0, format!("档位 2：IP 层在工作（生效 {ap} 条），不全拒 UDP 443"))
                } else {
                    (1, "档位 2 但守护未跑且 IP 层没起来：按档位回落，内核侧拒绝 UDP 443 让 App 回 TCP".into())
                }
            }
        };
        let master = self.master_enabled();
        if !master {
            want = 0;
            note = "总开关关：不拦 UDP 443，守护链已清".into();
        }
        let mut doq_want = 0;
        // r200: DoQ 守卫条件 DOT||DOH (与守护 mode1
        // quic_reject_ports 同口径; 只开 DoH 时 853/784
        // 也不漏)。
        if master && m == 1
            && (self.cfg_or("DOT_FILTER", "0") == "1" || self.cfg_or("DOH_FILTER", "0") == "1")
        {
            let (ok, why) = self.doq_precheck_ok();
            if ok {
                doq_want = 1;
                note.push_str("；DoQ UDP 853/784 已拒绝（DOT/DOH 开+档位 1）");
            } else {
                note.push_str(&format!("；{why}"));
            }
        }
        let prev = self.quicguard_get("guard");
        let prev_doq = self.quicguard_get("doq");
        let specs: [(&str, i32, &[u16]); 2] = [("guard", want, &GUARD_PORTS), ("doq", doq_want, &DOQ_PORTS)];
        if fast && want.to_string() == prev && doq_want.to_string() == prev_doq {
            let mut ok = true;
            for (kind, w, ports) in specs {
                for fam in [4, 6] {
                    let bin = ipt_bin(fam);
                    if !self.has(bin) {
                        continue;
                    }
                    let ch = if kind == "doq" { doq_chain(fam) } else { guard_chain(fam) };
                    for port in ports {
                        let jump = self
                            .ipt(bin, "filter", &["-C", "OUTPUT", "-p", "udp", "--dport", &port.to_string(), "-j", ch])
                            .ok();
                        if (w == 1 && !jump) || (w == 0 && jump) {
                            ok = false;
                        }
                    }
                }
            }
            if ok {
                return;
            }
        }
        for (kind, w, ports) in specs {
            for fam in [4, 6] {
                let bin = ipt_bin(fam);
                if !self.has(bin) {
                    continue;
                }
                let ch = if kind == "doq" { doq_chain(fam) } else { guard_chain(fam) };
                if w == 1 {
                    self.ipt_clean_jumps(bin, ch);
                    self.ipt(bin, "filter", &["-N", ch]);
                    self.ipt(bin, "filter", &["-F", ch]);
                    for (uid, mode) in self.app_rules_effective() {
                        let tgt = if mode == "allow" { "RETURN" } else { "DROP" };
                        self.ipt(bin, "filter", &["-A", ch, "-m", "owner", "--uid-owner", &uid.to_string(), "-j", tgt]);
                    }
                    for port in ports {
                        let reject = if fam == 6 { "icmp6-port-unreachable" } else { "icmp-port-unreachable" };
                        self.ipt(bin, "filter", &["-A", ch, "-p", "udp", "--dport", &port.to_string(), "-j", "REJECT", "--reject-with", reject]);
                        if !self.ipt(bin, "filter", &["-C", "OUTPUT", "-p", "udp", "--dport", &port.to_string(), "-j", ch]).ok() {
                            self.ipt(bin, "filter", &["-I", "OUTPUT", "1", "-p", "udp", "--dport", &port.to_string(), "-j", ch]);
                        }
                    }
                } else {
                    self.ipt_drop(bin, ch);
                }
            }
        }
        // 装/拆后验首端口跳转再写状态（失败如实写实际值，下轮重试）
        let (mut actual, mut doq_actual) = (want, doq_want);
        for (kind, w, port) in [("guard", want, 443u16), ("doq", doq_want, 853u16)] {
            for fam in [4, 6] {
                let bin = ipt_bin(fam);
                if !self.has(bin) {
                    continue;
                }
                let ch = if kind == "doq" { doq_chain(fam) } else { guard_chain(fam) };
                let jump = self
                    .ipt_w(bin, "2", "filter", &["-C", "OUTPUT", "-p", "udp", "--dport", &port.to_string(), "-j", ch])
                    .ok();
                if w == 1 && !jump {
                    if kind == "doq" {
                        doq_actual = 0;
                    } else {
                        actual = 0;
                    }
                    note.push_str(&format!("；guard 链装载失败（{bin} 跳转不在位，下轮重试）"));
                } else if w == 0 && jump {
                    if kind == "doq" {
                        doq_actual = 1;
                    } else {
                        actual = 1;
                    }
                    note.push_str(&format!("；guard 链拆除未完成（{bin} 跳转残留，下轮重试）"));
                }
            }
        }
        self.quicguard_put(actual, &note, doq_actual, doq_want);
        if actual == 1 && prev != "1" {
            self.log(&format!("档位回落：内核侧拒绝 UDP 443（{note}）"));
        }
        if doq_actual == 1 && prev_doq != "1" {
            self.log("DoQ 覆盖：内核侧拒绝 UDP 853/784（DOT/DOH 开+档位 1，系统解析器预检通过）");
        }
    }
    fn empty_guard(&self, _mode: &str) -> String {
        if !self.ipt_lock_ok() {
            return "empty_guard=off list_ips=0 list_src=lock_busy".into();
        }
        let mut t = self.list_total();
        if t == 0 {
            t = self.domain_base();
        }
        let mut chg = false;
        for bin in ["iptables", "ip6tables"] {
            if !self.has(bin) {
                continue;
            }
            if !self.ipt_w(bin, "1", "mangle", &["-S", "NORA_ADBLOCK"]).ok() {
                continue;
            }
            for proto in ["tcp", "udp"] {
                while self.ipt_w(bin, "1", "mangle", &["-C", "NORA_ADBLOCK", "-p", proto, "--dport", "443", "-j", "RETURN"]).ok() {
                    if !self.ipt_w(bin, "1", "mangle", &["-D", "NORA_ADBLOCK", "-p", proto, "--dport", "443", "-j", "RETURN"]).ok() {
                        break;
                    }
                    chg = true;
                }
            }
        }
        let st = self.d("ipblk.emptyguard");
        if read_lossy(&st).trim() != "off" {
            self.log(&format!("empty guard: 已停用绕过（清单 {t} 条），udp443 照常进守护队列判定"));
            write_text(&st, "off\n");
        }
        if chg {
            self.log("empty guard: 内核规则已更新（off）");
        }
        format!("empty_guard=off list_ips={t} list_src=ipblock.list（解析轮次交替时条数会跳，属正常）")
    }
}

// ================= 状态分类 / 基数 / 原因 =================

impl Ctx {
    fn domain_base(&self) -> i64 {
        let f = self.listdir.join("blocklist.txt");
        if !f.is_file() {
            return 0;
        }
        let sig = file_sig(&f);
        let size = std::fs::metadata(&f).map(|m| m.len() as i64).unwrap_or(0);
        let cf = self.d(".ipblk.domain_base");
        if !sig.is_empty() && cf.is_file() {
            let text = read_lossy(&cf);
            let parts: Vec<&str> = text.split_whitespace().collect();
            if parts.len() == 2 && parts[0] == sig && is_digits(parts[1]) {
                let n = parse_i64(parts[1]);
                if size > 65536 && n * 64 < size {
                    self.log(&format!("domain_base 缓存异常（size={size} base={n}），重算自愈"));
                } else if size > 0 && n == 0 {
                    self.log(&format!("domain_base 缓存异常（size={size} base=0），重算自愈"));
                } else {
                    return n;
                }
            }
        }
        let n = read_lossy(&f)
            .lines()
            .filter(|l| {
                let t = l.trim_start_matches(|c| c == ' ' || c == '\t');
                !t.is_empty() && !t.starts_with('#')
            })
            .count() as i64;
        if !sig.is_empty() {
            write_atomic(&cf, &format!("{sig} {n}\n"));
        }
        n
    }
    fn build_reason(&self) -> String {
        let base = self.domain_base();
        let q = parse_i64(&self.build_field("queried"));
        let ips = parse_i64(&self.build_field("ips4")) + parse_i64(&self.build_field("ips6"));
        let note = self.build_field("note");
        let last = self.build_field("last_run");
        let fake = parse_i64(&self.net_get("net_fake"));
        if base < 1 {
            return "域名基数为 0：blocklist.txt 不存在或为空（装完/云端清表后还没更新规则），本轮不会查上游".into();
        }
        if last.is_empty() {
            return "还没开跑：没有可用的解析记录（点「立即刷新」）".into();
        }
        if q < 1 {
            return match note.as_str() {
                "no_domains" => "域名基数为 0，本轮已跳过（不再空转）".into(),
                "budget_exhausted" => "预算截断：还没查到任何域名就到预算，可加大 IPBLOCK_BUDGET_S".into(),
                _ => format!("本轮没查任何域名（note={}）", if note.is_empty() { "空" } else { &note }),
            };
        }
        if ips < 1 {
            if fake > 0 {
                return format!("出口返回全是假地址：{fake} 个域名拿到 198.18/0.0.0.0/127.x，已逐条剔除（换 IPBLOCK_UPSTREAM）");
            }
            if note == "budget_exhausted" {
                return format!("预算截断：查了 {q} 个域名，预算用完时还没产出可用地址");
            }
            return format!("查了 {q} 个域名，全部无解析结果（NXDOMAIN/超时，note={}）", if note.is_empty() { "空" } else { &note });
        }
        format!("解析产出正常：{ips} 条")
    }
    fn state_class(&self) -> String {
        let ran = parse_i64(&self.build_field("last_epoch"));
        if ran <= 0 {
            return "idle".into();
        }
        // bypass fail 只说明可选旁路没建成，不等于劫持（r152
        // egress/DNS 全通仍报 hijacked）；真劫持看 canary/fake
        if self.net_get("net_hijacked") == "1" {
            return "hijacked".into();
        }
        if parse_i64(&self.net_get("net_fake")) > 50 {
            return "fake".into();
        }
        if self.list_total() <= 0 {
            return "empty".into();
        }
        "running".into()
    }
    fn state_text(&self, applied: Option<i64>) -> String {
        let t = self.list_total();
        let ap = applied.unwrap_or_else(|| self.live_total());
        let fake = parse_i64(&self.net_get("net_fake"));
        let aps = if ap > 0 {
            format!("内核生效 {ap} 条（聚合后）")
        } else {
            "内核未生效（0 条）".into()
        };
        let fks = if fake > 0 { format!("；已剔除假地址 {fake} 个") } else { String::new() };
        match self.state_class().as_str() {
            "idle" => format!("解析未运行：还没查过上游；入库 {t} 条，{aps}"),
            "hijacked" => format!("解析完成：入库 {t} 条，{aps}{fks}"),
            "empty" => format!("清单为空：解析跑过但没有可用条目；{aps}；{}", self.build_reason()),
            _ => format!("解析正常：入库 {t} 条，{aps}"),
        }
    }
}

// ================= 旧引擎残留清理 =================

impl Ctx {
    pub fn quic_residue_clean(&self) -> String {
        let mut qn = self.cfg_or("QUICD_QUEUE", "47");
        if !is_digits(&qn) {
            qn = "47".into();
        }
        let mut hit = false;
        for f in ["nora-quicd", "bin/nora-quicd-arm64", "bin/nora-quicd-amd64"] {
            let p = self.moddir.join(f);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
                self.log(&format!("清残留：删除引擎二进制 {f}"));
                hit = true;
            }
        }
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten() {
                if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) {
                    let cmd = proc_cmdline_str(pid);
                    if cmd.split_whitespace().any(|a| a.ends_with("nora-quicd")) {
                        unsafe { crate::sys::kill(pid, crate::sys::SIGKILL) };
                        self.log(&format!("清残留：停掉还在跑的 nora-quicd（pid {pid}）"));
                        hit = true;
                    }
                }
            }
        }
        for f in ["quicd.pid", "quic.state", "quicd.exempt", "quicd.log", "quic.fallback"] {
            let p = self.d(f);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
                self.log(&format!("清残留：删除引擎状态文件 {f}"));
                hit = true;
            }
        }
        for bin in ["iptables", "ip6tables"] {
            if !self.has(bin) {
                continue;
            }
            let mut n = 0;
            while self.ipt(bin, "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "NFQUEUE", "--queue-num", &qn, "--queue-bypass"]).ok() {
                n += 1;
            }
            while self.ipt(bin, "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-j", "NFQUEUE", "--queue-num", &qn]).ok() {
                n += 1;
            }
            if n > 0 {
                self.log(&format!("清残留：删除 {bin} 上 443→NFQUEUE(queue {qn}) 规则 {n} 条"));
                hit = true;
            }
            for m in BOX_MARKS {
                let mut n = 0;
                while self
                    .ipt(bin, "filter", &["-D", "OUTPUT", "-p", "udp", "--dport", "443", "-m", "mark", "--mark", &m.to_string(), "-j", "RETURN"])
                    .ok()
                {
                    n += 1;
                }
                if n > 0 {
                    self.log(&format!("清残留：删除 {bin} 上 443 标记 {m} 的豁免 RETURN 规则 {n} 条"));
                    hit = true;
                }
            }
        }
        const DEAD_KEYS: &[&str] = &[
            "QUICD_QUEUE", "QUIC_ENGINE", "QUIC_DECRYPT", "QUIC_IPREV", "QUIC_QUEUE", "QUIC_MEMO_TTL_S",
            "IP_TABLE_TTL_MAX", "QUIC_FILTER", "IPREV_MODE", "IPREV_ENABLE", "IPREV_BACKEND", "IPREV_MAX",
            "IPREV_TCP", "IPREV_CHAIN4", "IPREV_CHAIN6", "IPREV_SET4", "IPREV_SET6", "IPREV_INTERVAL_H",
            "IPREV_UPSTREAM", "IPREV_UPSTREAM2", "IPREV_TTL_MIN", "IPREV_TTL_MAX", "IPREV_BUDGET_S",
            "IPREV_CONCURRENCY", "IPREV_ALLOW_MAX", "IPBLK_BACKEND", "IPBLK_TCP", "IPBLK_SET4", "IPBLK_SET6",
            "IPBLK_TTL_MIN", "IPBLK_TTL_MAX", "IPBLK_BUDGET_S", "IPBLK_CONCURRENCY", "IPBLK_ALLOW_MAX", "IPBLK_ENABLE",
        ];
        let cfg = self.d("config");
        if cfg.is_file() {
            let text = read_lossy(&cfg);
            let before = text.lines().count();
            let mut out = String::new();
            for line in text.lines() {
                let key = line.split('=').next().unwrap_or("");
                if line.contains('=') && DEAD_KEYS.contains(&key) {
                    continue;
                }
                out.push_str(line);
                out.push('\n');
            }
            let after = out.lines().count();
            if !out.is_empty() && after < before {
                write_atomic(&cfg, &out);
                self.log(&format!("清残留：清掉 config 里的引擎键 {} 行", before - after));
                hit = true;
            }
        }
        if self.backend_cached() != "ipset" {
            self.ipset_off();
        }
        if self.backend_cached() != "nft" {
            self.nft_off();
        }
        let mut removed = String::new();
        for f in [
            "iprev.apply", "iprev.backend", "iprev.scope", "iprev.refresh", "iprev.fallback", "iprev.log",
            "iprev.ipt.batch", "iprev.ipt.swap", "ipblock.apply", "ipblock.backend", "ipblock.log", "ipblock.fallback",
        ] {
            let p = self.d(f);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
                removed.push_str(&format!(" {f}"));
                hit = true;
            }
        }
        if let Ok(rd) = std::fs::read_dir(&self.data) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("quicd.") {
                    let _ = std::fs::remove_file(e.path());
                    removed.push_str(&format!(" {name}"));
                    hit = true;
                }
            }
        }
        if !removed.is_empty() {
            self.log(&format!("清残留：删掉旧版状态文件{removed}"));
        }
        if hit {
            "ok cleaned=1（明细在 data/log/ipblk.log）".into()
        } else {
            "ok cleaned=0".into()
        }
    }
}

// ================= 负缓存 / 出口体检 =================

impl Ctx {
    fn neg_seed(&self) {
        // DoH 填充（IPBLOCK_DOH=1 且 dohfill.sh 在）：20 分钟节流 + 单飞锁，
        // detached 跑脚本（外部脚本，非 adblock/ipblk 本体）。
        if self.cfg_or("IPBLOCK_DOH", "0") == "1" && is_exec(&self.moddir.join("dohfill.sh")) {
            let lock = self.d("nora_doh.lock");
            let stamp = self.d("nora_doh.stamp");
            if now_epoch() - mtime_epoch(&stamp) > 1200 {
                if lock.is_dir() {
                    let owner = read_lossy(&lock.join("owner"));
                    let pid: i32 = owner.split('-').next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
                    if now_epoch() - mtime_epoch(&lock) > 1800 || !pid_alive(pid) {
                        let _ = std::fs::remove_dir_all(&lock);
                    }
                }
                if std::fs::create_dir(&lock).is_ok() {
                    let tok = format!("{}-{}", std::process::id(), now_epoch());
                    write_text(&lock.join("owner"), &format!("{tok}\n"));
                    // 经 --detach 跑 sh -c 收尾（写 stamp + 验 token 清锁）
                    let exe = self.self_exe();
                    let script = "sh \"$1/dohfill.sh\" >>\"$2/doh.log\" 2>&1; date +%s > \"$2/nora_doh.stamp\" 2>/dev/null; [ \"$(cat \"$2/nora_doh.lock/owner\" 2>/dev/null)\" = \"$3\" ] && rm -rf \"$2/nora_doh.lock\" 2>/dev/null";
                    let _ = std::process::Command::new(&exe)
                        .args(["--detach", "--", "sh", "-c", script, "_"])
                        .arg(&self.moddir)
                        .arg(&self.data)
                        .arg(&tok)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn();
                }
            }
        }
        if self.cfg_or("IPBLOCK_NEG_FORCE", "1") == "0" {
            return;
        }
        let log = read_lossy(&self.d("ipblk.refresh.log"));
        if log.is_empty() || log.contains("budget_exhausted") {
            return;
        }
        let queried = log
            .split("queried=")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if queried <= 0 {
            return;
        }
        let ck = self.d("ipcache.tsv");
        let bl = self.listdir.join("blocklist.txt");
        let cache_text = read_lossy(&ck);
        let has_real = cache_text.lines().any(|l| {
            let mut it = l.split('\t');
            matches!(it.next(), Some("a") | Some("b"))
                && it.next().map(|ip| ip.chars().next().map(|c| ('1'..='9').contains(&c)).unwrap_or(false)).unwrap_or(false)
        });
        if !has_real {
            return;
        }
        let fake = self.net_get("net_fake");
        if !fake.is_empty() && fake != "0" {
            return;
        }
        if !ck.is_file() || !bl.is_file() {
            return;
        }
        let now = now_epoch();
        let ttl: i64 = self.cfg_or("IPBLOCK_NEG_TTL_S", "1800").parse().unwrap_or(1800);
        let jit: i64 = self.cfg_or("IPBLOCK_NEG_JITTER_S", "21600").parse().unwrap_or(21600);
        let mut seen: HashSet<String> = HashSet::new();
        for line in cache_text.lines() {
            if line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 4 {
                seen.insert(f[3].to_string());
            }
        }
        let mut add = String::new();
        // 简单 LCG 抖动（shell rand() 同目的：摊开重试时刻）
        let mut seed = (now as u64) ^ ((std::process::id() as u64) << 16);
        for line in read_lossy(&bl).lines() {
            let d = line.strip_prefix('!').unwrap_or(line);
            if d.is_empty() || d.starts_with('#') || seen.contains(d) {
                continue;
            }
            seen.insert(d.to_string());
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let jitter = if jit > 0 { ((seed >> 33) % (jit as u64)) as i64 } else { 0 };
            add.push_str(&format!("b\t0.0.0.0\t{}\t{}\n", now + ttl + jitter, d));
        }
        if !add.is_empty() {
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&ck) {
                let _ = f.write_all(add.as_bytes());
            }
        }
    }
    /// 解析出口体检：金丝雀域名探 config 上游+国内公共 DNS，只留真实
    /// 地址出口写进 env 供后续 upstreams/builder 用。返回选中的上游对。
    fn dns_egress_pick(&self) -> Option<(String, String)> {
        // r189: 自研 Rust DNS 探针先行, 不依赖 busybox
        // (临时 root 环境未必有); busybox nslookup 只兜底。
        let canary = self.net_domain();
        if canary.is_empty() || !canary.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
            self.log("dns egress: 探针域名非法，跳过体检");
            return None;
        }
        let cands = [
            self.cfg_or("IPBLOCK_UPSTREAM", "223.5.5.5"),
            self.cfg_or("IPBLOCK_UPSTREAM2", "119.29.29.29"),
            "223.5.5.5".into(),
            "119.29.29.29".into(),
        ];
        let mut good: Vec<String> = Vec::new();
        for u in cands {
            if good.contains(&u) {
                continue;
            }
            if !valid_ip(&u) {
                self.log(&format!("dns egress probe: 上游值非法已跳过: {u}"));
                continue;
            }
            let mut r = rust_dns_probe(&canary, &u);
            if r.is_empty() && self.has("busybox") {
                let out = self.run_env(
                    "busybox",
                    &["nslookup", &canary, &u],
                    None,
                    &[],
                    Some(Duration::from_secs(5)),
                );
                // r183: busybox nslookup 首行 Address 是服务器本身
                // (诊断2027: 223.5.5.5 -> 223.5.5.5 [ok])，旧解析
                // 拿服务器地址当应答，出口死也报 ok。只认 Name: 之后
                // 的 Address 且排除上游自身。
                r = nslookup_answer(&out.stdout, &u);
            }
            let v = if r.is_empty() {
                "dead"
            } else if is_bogus_ip(&r) {
                "fake"
            } else {
                "ok"
            };
            self.log(&format!("dns egress probe: {u} -> {} [{v}]", if r.is_empty() { "none" } else { &r }));
            if v == "ok" {
                good.push(u);
            }
        }
        if good.is_empty() {
            self.log("dns egress: 没有可用出口（都失败或都回假地址），保持 config 原样，不用境外 DNS 兜底");
            return None;
        }
        let first = good[0].clone();
        let second = good.get(1).cloned().unwrap_or_else(|| first.clone());
        std::env::set_var("IPBLOCK_UPSTREAM", &first);
        std::env::set_var("IPBLOCK_UPSTREAM2", &second);
        self.log(&format!("dns egress: 选用 {}", good.join(" ")));
        Some((first, second))
    }
}

/// r189: 自研 Rust DNS 出口探针。UDP 查询带 SELF_MARK
/// (链上豁免, 不被自家 DNS 判定拦金丝雀域名), 应答用
/// packet 解析器取 A 地址, 排除上游自身。失败返回空,
/// 调用方再走 busybox 兜底, 永久 root 行为不降。
fn rust_dns_probe(canary: &str, upstream: &str) -> String {
    use std::os::unix::io::AsRawFd;
    let Ok(up_ip) = upstream.parse::<IpAddr>() else { return String::new() };
    let bind: &str = if up_ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(sock) = std::net::UdpSocket::bind(bind) else { return String::new() };
    let _ = crate::sys::setsockopt_int(
        sock.as_raw_fd(),
        1, // SOL_SOCKET
        crate::sys::SO_MARK,
        crate::rules::SELF_MARK as i32,
    );
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    if sock.connect((up_ip, 53)).is_err() {
        return String::new();
    }
    let id = crate::sys::random_u16();
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in canary.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return String::new();
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    if sock.send(&q).is_err() {
        return String::new();
    }
    let mut buf = [0u8; 2048];
    let Ok(n) = sock.recv(&mut buf) else { return String::new() };
    if n < 12 || buf[0..2] != id.to_be_bytes() {
        return String::new();
    }
    match nora_packet::parse_dns_response(&buf[..n]) {
        Some(resp) => resp
            .addrs
            .iter()
            .map(|a| a.to_string())
            .find(|a| a != upstream)
            .unwrap_or_default(),
        None => String::new(),
    }
}

/// r183: busybox nslookup 应答解析。输出形态：
///   Server: 223.5.5.5 / Address 1: 223.5.5.5（服务器）
///   Name: ad.doubleclick.net / Address 1: 142.250.x.x（应答）
/// 只取 Name: 之后的 Address，排除上游自身；无应答返回空。
fn nslookup_answer(stdout: &str, upstream: &str) -> String {
    let mut seen_name = false;
    for line in stdout.lines() {
        let line = line.trim();
        if line.starts_with("Name:") || line.starts_with("Name ") {
            seen_name = true;
            continue;
        }
        if !seen_name || !line.starts_with("Address") {
            continue;
        }
        // "Address 1: 1.2.3.4" / "Address: 1.2.3.4" / v6 同形
        let Some((_, rest)) = line.split_once(':') else { continue };
        let cand = rest.split_whitespace().next().unwrap_or("");
        if cand != upstream && valid_ip(cand) {
            return cand.to_string();
        }
    }
    String::new()
}

/// r183: daemon apply 是否进行中（rules.env reason=applying 且
/// at 新鲜）。at 只在 apply 开始落一次，长 apply 不刷新，故
/// 300s 新鲜窗与 sync 让路口径一致；超窗视为陈旧（守护死在
/// apply 中）不再等。时钟回拨（now<at）仍算进行中，等候有
/// 上限封顶不怕。
fn daemon_apply_in_progress(reason: &str, at: i64, now: i64) -> bool {
    reason == "applying" && at > 0 && now - at < 300
}

/// r183: refresh 熔断（出口死/劫持/大面积失败）后短重试判定。
/// 诊断2027: 软重启后 refresh 在 daemon apply 未完成、系统
/// 服务未起时开跑，313 全败熔断；清单剩 1009 非空，empty_retry
/// 不触发，due() 又有 15 分钟防抖+2h 间隔，塌陷清单挂满周期。
/// 熔断且清单塌陷（<2000，正常万级）时 5 分钟后允许短重试。
fn abort_retry_due(note: &str, last_refresh_epoch: i64, list_total: i64, now: i64) -> bool {
    matches!(
        note,
        "dns_egress_dead_abort" | "dns_block_hijack_abort" | "dns_mass_fail_abort"
    ) && list_total < 2000
        && last_refresh_epoch > 0
        && now - last_refresh_epoch >= 300
}

/// r183: 熔断短重试退避：300s 起翻倍，封顶 3600s（出口真死
/// 时不每 5 分钟洪泛，恢复后最迟 1h 内自愈，不等 2h 周期）。
fn abort_retry_interval(count: i64) -> i64 {
    let shift = count.clamp(0, 4) as u32;
    (300i64 << shift).min(3600)
}

// ================= refresh worker =================

impl Ctx {
    fn shield_worker(&self, pid: i32) {
        if pid <= 0 {
            return;
        }
        write_text(Path::new(&format!("/proc/{pid}/oom_score_adj")), "-1000\n");
        for cg in ["/sys/fs/cgroup/system/uid_0/cgroup.procs", "/dev/cpuset/tasks", "/dev/cpuctl/tasks"] {
            let p = Path::new(cg);
            if p.exists() && std::fs::write(p, format!("{pid}\n")).is_ok() {
                break;
            }
        }
        let cgroup = read_lossy(Path::new(&format!("/proc/{pid}/cgroup"))).replace('\n', " ");
        if !cgroup.trim().is_empty() {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(self.d("ipblk.log")) {
                let _ = writeln!(f, "{} worker shield: pid={pid} {cgroup}", now_stamp());
            }
        }
    }
    fn worker_trap(&self, rc: i32) {
        self.net_bypass_off();
        let me = std::process::id().to_string();
        if read_lossy(&self.d("ipblk.refresh.pid")).trim() == me {
            let _ = std::fs::remove_file(self.d("ipblk.refresh.pid"));
        }
        let owner = read_lossy(&self.d("ipblk.refresh.lock/owner"));
        let owner = owner.trim();
        if owner == format!("pid={me}")
            || owner.starts_with(&format!("pid={me} "))
            || owner == me
            || owner.starts_with(&format!("{me}-"))
        {
            let _ = std::fs::remove_dir_all(self.d("ipblk.refresh.lock"));
        }
        if !self.d("ipblk.refresh.done").is_file() {
            write_text(
                &self.d("ipblk.refresh.log"),
                &format!("aborted=1 rc={rc} pid={me} at={}\n", crate::tz::format_local(now_epoch())),
            );
        }
    }
    pub fn refresh_worker(&self) -> i32 {
        if !self.master_enabled() {
            return 0;
        }
        let lock = self.d("ipblk.refresh.lock");
        let owner = read_lossy(&lock.join("owner"));
        let env_tok = std::env::var("IPBLK_REFRESH_TOKEN").unwrap_or_default();
        let owner_tok = owner.trim().rsplit("token=").next().unwrap_or("").trim().to_string();
        if !env_tok.is_empty() && owner_tok == env_tok {
            write_text(&lock.join("owner"), &format!("pid={} token={env_tok}\n", std::process::id()));
        } else if std::fs::create_dir(&lock).is_ok() {
            write_text(&lock.join("owner"), &format!("pid={0} token=direct-{0}\n", std::process::id()));
        } else {
            let wpid: i32 = owner
                .split("pid=")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if wpid > 0 && pid_is_worker(wpid) {
                self.log(&format!("fix54r2: refresh 已有 worker pid={wpid}，本次退出防双起"));
                return 0;
            }
            let _ = std::fs::remove_dir_all(&lock);
            if std::fs::create_dir(&lock).is_err() {
                return 0;
            }
            write_text(&lock.join("owner"), &format!("pid={0} token=direct-{0}\n", std::process::id()));
        }
        write_text(&self.d("ipblk.refresh.pid"), &format!("{}\n", std::process::id()));
        self.shield_worker(std::process::id() as i32);
        WORKER_SIG.store(0, Ordering::SeqCst);
        unsafe {
            crate::sys::signal(2, worker_sig_handler as usize);
            crate::sys::signal(15, worker_sig_handler as usize);
            crate::sys::signal(1, worker_sig_handler as usize);
        }
        let rc = self.refresh_worker_inner();
        let sig = WORKER_SIG.load(Ordering::SeqCst);
        let final_rc = if sig != 0 { 128 + sig } else { rc };
        self.worker_trap(final_rc);
        final_rc
    }
    /// r183: 等 daemon apply 完成再解析，上限 180s（vivo apply
    /// 实测 ~47s，慢后端留足余量）；apply 陈旧（at 超 300s，
    /// 守护死在 apply 中）或超时则照常解析不无限等。返回
    /// false = 等候中收到终止信号，调用方直接收尾。
    fn wait_daemon_apply(&self) -> bool {
        let renv = self.d("rules.env");
        let mut waited = 0i64;
        loop {
            if WORKER_SIG.load(Ordering::SeqCst) != 0 {
                return false;
            }
            let reason = kv_get_file(&renv, "reason");
            let at = parse_i64(&kv_get_file(&renv, "at"));
            if !daemon_apply_in_progress(&reason, at, now_epoch()) {
                if waited > 0 {
                    self.log(&format!("daemon apply 已完成，refresh 开始解析（等了 {waited}s）"));
                }
                return true;
            }
            if waited >= 180 {
                self.log("daemon apply 等候超时 180s，refresh 照常解析（下轮熔断短重试兜底）");
                return true;
            }
            if waited == 0 {
                self.log("refresh 等 daemon apply 完成再解析（链/豁免未装时查询全败）");
            }
            std::thread::sleep(Duration::from_secs(2));
            waited += 2;
        }
    }
    fn refresh_worker_inner(&self) -> i32 {
        let Some(bin) = self.builder_bin() else {
            self.log("refresh skipped: nora-ipblock missing");
            return 1;
        };
        if self.domain_base() < 1 {
            self.log("refresh skipped: 域名基数为 0（blocklist.txt 缺失/为空）");
            write_text(
                &self.d("ipblk.refresh.log"),
                &format!("skip=1 reason=no_domains base=0 at={}\n", crate::tz::format_local(now_epoch())),
            );
            write_text(
                &self.d("ipblock.state"),
                &format!(
                    "last_run={}\nkind=refresh\nok=0\nnote=no_domains\ndomains_block=0\nqueried=0\nquery_ok=0\nquery_fail=0\nfail_domains=0\nips4=0\nips6=0\nips_vetoed=0\n",
                    crate::tz::format_local(now_epoch())
                ),
            );
            if self.master_enabled() {
                self.sync();
            } else {
                self.off();
            }
            self.empty_guard("auto");
            write_text(&self.d("ipblk.refresh.done"), &format!("{}\n", now_epoch()));
            return 0;
        }
        // r183: daemon apply 未完成（链/豁免未装、队列已绑未
        // 判定、xtables 锁被占）时不解析。诊断2027 临时 root
        // 软重启: refresh 20:24:38 开跑，daemon rules applied
        // 20:25:28，期间 settings 服务未起、cloud meta 失败，
        // 313 查询全败熔断且无短重试。等 apply 落定再查；
        // 永久 root 正常时 apply 早已完成，零等待不改变行为。
        if !self.wait_daemon_apply() {
            return 0; // 等候中收到信号，worker_trap 收尾
        }
        crate::sys::lower_priority();
        self.net_bypass_on();
        let picked = self.dns_egress_pick();
        // r164: r154 封顶过头（budget60/conc32）真机一轮只查
        // 4287/154960，IP 清单 12775→4775 覆盖塌陷。恢复
        // budget 下限 120、conc 上限 64（config 现值 60/64）；
        // 后台低优先级跑，热域名优先排序保证先查到的最有用。
        let budget: i64 = self
            .cfg_or("IPBLOCK_BUDGET_S", "120")
            .parse()
            .unwrap_or(120)
            .clamp(120, 240);
        let conc: i64 = self
            .cfg_or("IPBLOCK_CONCURRENCY", "64")
            .parse()
            .unwrap_or(64)
            .clamp(8, 64);
        self.log(&format!(
            "refresh params: budget={budget}s conc={conc} neg_force={}",
            self.cfg_or("IPBLOCK_NEG_FORCE", "1")
        ));
        let data_s = self.data.to_string_lossy().into_owned();
        let mut envs: Vec<(&str, String)> = vec![
            ("IPBLOCK_BUDGET_S", budget.to_string()),
            ("IPBLOCK_CONCURRENCY", conc.to_string()),
        ];
        if let Some((u1, u2)) = &picked {
            envs.push(("IPBLOCK_UPSTREAM", u1.clone()));
            envs.push(("IPBLOCK_UPSTREAM2", u2.clone()));
        }
        let env_refs: Vec<(&str, &str)> = envs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let out = self.run_env(
            &bin.to_string_lossy(),
            &["-data", &data_s, "--refresh"],
            None,
            &env_refs,
            Some(Duration::from_secs((budget + 60) as u64)),
        );
        self.net_bypass_off();
        self.net_filter();
        let text = format!("{}{}", out.stdout, out.stderr);
        let text = text.trim_end_matches('\n').to_string();
        self.log(&format!("refresh rc={} {text}", out.rc));
        if text.contains("note=kept_old") {
            self.log("refresh 本轮解析大面积失败/清单将刷小，已保留旧清单不覆盖（下轮自动重试）");
        }
        write_text(&self.d("ipblk.refresh.log"), &format!("{text}\n"));
        self.neg_seed();
        if self.master_enabled() {
            self.sync();
        } else {
            self.off();
        }
        self.empty_guard("auto");
        write_text(&self.d("ipblk.refresh.done"), &format!("{}\n", now_epoch()));
        0
    }
    /// 面板「立即刷新」触发：mkdir 锁防双起，detached self-exec worker。
    /// 返回 (ok, 输出行)。
    pub fn refresh(&self) -> (bool, String) {
        if !self.master_enabled() {
            return (false, "error: ENABLED!=1（总开关关着，不刷新 IP 层）".into());
        }
        if !self.enabled2() {
            return (false, "error: 当前档位不是「IP 拦截」（在上面的下拉里选第 2 项，卡里的开关也跟着它）".into());
        }
        if self.builder_bin().is_none() {
            return (false, "error: nora-ipblock missing".into());
        }
        let rp = self.d("ipblk.refresh.pid");
        let lock = self.d("ipblk.refresh.lock");
        if std::fs::create_dir(&lock).is_err() {
            let mut rop: i32 = read_lossy(&rp).trim().parse().unwrap_or(0);
            if rop <= 0 {
                rop = read_lossy(&lock.join("owner"))
                    .split("pid=")
                    .nth(1)
                    .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
            if rop > 0 && pid_is_worker(rop) {
                return (true, format!("ok refresh_running=1 pid={rop}"));
            }
            let _ = std::fs::remove_dir_all(&lock);
            let _ = std::fs::remove_file(&rp);
            if std::fs::create_dir(&lock).is_err() {
                return (true, format!("ok refresh_running=1 pid={}", if rop > 0 { rop.to_string() } else { "unknown".into() }));
            }
        }
        let tok = format!("{}-{}", std::process::id(), now_epoch());
        write_text(&lock.join("owner"), &format!("pid={} token={tok}\n", std::process::id()));
        if self.d("ipblk.refresh.log").is_file() {
            let _ = std::fs::copy(self.d("ipblk.refresh.log"), self.d("ipblk.refresh.prev"));
        }
        let _ = std::fs::remove_file(self.d("ipblk.refresh.done"));
        let _ = std::fs::remove_file(self.d("ipblk.refresh.log"));
        let pid = self.spawn_self_detached(&["iprev-worker"], &[("IPBLK_REFRESH_TOKEN", &tok)]);
        let pid = pid.unwrap_or(0);
        if pid > 0 {
            write_text(&rp, &format!("{pid}\n"));
        }
        (true, format!("ok refresh_started=1 pid={pid}"))
    }
}

// ================= off / flush / mode-converge =================

impl Ctx {
    pub fn off(&self) {
        self.rules_off();
        self.ipt_off_all();
        self.app_sync();
        write_text(&self.d(".ipblk.offstamp"), &format!("{} {}\n", self.mode(), now_epoch()));
        self.quicguard_put(0, "off：IP 层已拆干净", 0, 0);
        let body = format!(
            "updated={}\nbackend={}\napplied4=0\napplied6=0\napplied_total=0\napply_ok=0\nstate_class=off\nstate_text=IP 层已关闭（off）\napply_note=off：IP 层已拆干净\n",
            now_stamp(),
            self.backend_cached()
        );
        write_atomic(&self.d("ipblk.apply"), &body);
        let _ = std::fs::remove_file(self.d("ipblk.refresh"));
        let _ = std::fs::remove_file(self.d("ipblk.scope"));
    }
    pub fn flush(&self) -> String {
        self.rules_off();
        self.ipt_off_all();
        self.app_sync();
        if self.builder_bin().is_some() {
            self.builder("--flush");
        }
        for f in ["ipblk.apply", "ipblk.refresh", "ipblk.scope", "ipblk.backend", "ipblk.ebpf.state", "ipblk.ipt.batch", "ipblk.ipt.swap"] {
            let _ = std::fs::remove_file(self.d(f));
        }
        "ok flushed=1".into()
    }
    pub(crate) fn reapply_bg(&self) {
        if !self.master_enabled() {
            return;
        }
        // detached iprev-ensure，rc 落 daemon.log（shell 同口径）
        let exe = self.self_exe();
        let script = "\"$1\" iprev-ensure; echo \"$(date '+%Y-%m-%d %H:%M:%S') ensure-all: iprev-ensure rc=$?\" >> \"$2\"";
        let _ = std::process::Command::new(&exe)
            .args(["--detach", "--", "sh", "-c", script, "_"])
            .arg(&exe)
            .arg(self.d("daemon.log"))
            .env("NORA_MODDIR", &self.moddir)
            .env("NORA_DATA_DIR", &self.data)
            .env("NORA_ADBLOCK_DIR", &self.data)
            .env("NORA_LIST_DIR", &self.listdir)
            .env("NORA_ADBLOCK_MODULE_PROP", self.moddir.join("module.prop"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
    pub fn mode_converge(&self, mode: i32) {
        if mode != 2 || !self.master_enabled() {
            self.off();
        }
        if !self.master_enabled() {
            return;
        }
        self.app_sync();
        if mode == 2 {
            self.reapply_bg();
        }
        self.quic_guard(false);
    }
}

// ================= status =================

impl Ctx {
    fn slow_cache(&self) -> (HashMap<String, String>, i64) {
        let m = kv_map_file(&self.d(".status_slow.env"));
        let at = parse_i64(m.get("at").map(|s| s.as_str()).unwrap_or(""));
        let now = now_epoch();
        let age = if at <= 0 || now < at { 9999 } else { now - at };
        (m, age)
    }
    pub fn status_compute(&self, fresh: bool) -> String {
        let mut o = String::new();
        macro_rules! p {
            ($k:expr, $v:expr $(,)?) => {{
                o.push_str($k);
                o.push('=');
                o.push_str($v);
                o.push('\n');
            }};
        }
        let bk = self.backend_cached();
        p!("ipblk_mode", &self.mode().to_string());
        p!("ipblk_enable", if self.enabled2() { "1" } else { "0" });
        p!("ipblk_scope", SCOPE);
        p!("ipblk_backend", &bk);
        p!("ipblk_backend_label", &self.backend_label(&bk));
        p!("ipblk_fallback_backend", &self.fallback_cached());
        p!(
            "box_mode",
            &kv_get_file(&self.d("ipblk.apply"), "box_mode")
        );
        p!("ipblk_max", &self.max().to_string());
        p!("ipblk_ipt6", if self.ipt6_cached() { "1" } else { "0" });
        p!("ipblk_chain4", &self.ichain(4));
        p!("ipblk_chain6", &self.ichain(6));
        p!("ipblk_interval_h", &self.cfg_or("IPBLOCK_INTERVAL_H", "2"));
        p!("ipblk_upstream", &self.cfg_or("IPBLOCK_UPSTREAM", "223.5.5.5"));
        p!("ipblk_upstream2", &self.cfg_or("IPBLOCK_UPSTREAM2", "119.29.29.29"));
        let bs = kv_map_file(&self.d("ipblock.state"));
        let bf = |k: &str| bs.get(k).cloned().unwrap_or_default();
        let done_raw = read_lossy(&self.d("ipblk.refresh.done"));
        let done_ep = done_raw.split_whitespace().next().unwrap_or("").to_string();
        let done_fmt = if is_digits(&done_ep) {
            crate::tz::format_local(parse_i64(&done_ep))
        } else {
            String::new()
        };
        if is_digits(&done_ep) {
            p!("ipblk_build_last_run", &done_fmt);
            p!("ipblk_build_last_run_src", "done");
        } else {
            p!("ipblk_build_last_run", &bf("last_run"));
            p!("ipblk_build_last_run_src", "state");
        }
        p!("ipblk_build_last_done", &done_fmt);
        // restore/refresh 中 queried 不是全量口径，不派生假数
        let bq = parse_i64(&bf("queried")).max(0);
        let bb = parse_i64(&bf("domains_block")).max(0);
        let fu = if bf("kind") == "refresh" && bb > 0 { (bb - bq).max(0) } else { -1 };
        p!("ipblk_fail_unqueried", &fu.to_string());
        p!("ipblk_fail_note", &bf("note"));
        p!("ipblk_build_kind", &bf("kind"));
        p!("ipblk_build_ok", &bf("ok"));
        p!("ipblk_build_note", &bf("note"));
        p!("ipblk_build_queried", &bf("queried"));
        p!("ipblk_build_query_ok", &bf("query_ok"));
        p!("ipblk_build_query_fail", &bf("query_fail"));
        p!("ipblk_build_fail_domains", &bf("fail_domains"));
        p!("ipblk_build_fail_nodata", &bf("fail_nodata"));
        p!("ipblk_build_fail_examples", &bf("fail_examples"));
        p!("ipblk_build_domains_block", &bf("domains_block"));
        p!("ipblk_build_ips4", &bf("ips4"));
        p!("ipblk_build_ips6", &bf("ips6"));
        p!("ipblk_build_vetoed", &bf("ips_vetoed"));
        p!("ipblk_build_cache_total", &bf("cache_total"));
        p!("ipblk_build_reason", &self.build_reason());
        p!("ipblk_domain_base", &bb.to_string());
        p!("ipblk_bin", if self.builder_bin().is_some() { "ok" } else { "missing" });
        // apply 文件去重透传（applied_total 不透传，下面统一输出）
        let mut c4 = String::new();
        let mut cd: i64 = 0;
        let mut ap_total: i64 = 0;
        let ap_path = self.d("ipblk.apply");
        if ap_path.is_file() {
            let mut seen: HashSet<String> = HashSet::new();
            for line in read_lossy(&ap_path).lines() {
                let line = line.replace('\r', "");
                let Some((k, v)) = line.split_once('=') else { continue };
                if k == "applied_total" && ap_total == 0 {
                    ap_total = parse_i64(v).max(0);
                }
                if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    continue;
                }
                if k == "applied_total" || !seen.insert(k.to_string()) {
                    continue;
                }
                if k == "chain4" && c4.is_empty() {
                    c4 = v.to_string();
                }
                if k == "cap_dropped" && cd == 0 {
                    cd = parse_i64(v).max(0);
                }
                o.push_str(&line);
                o.push('\n');
            }
        }
        let (slow, slow_age) = self.slow_cache();
        let sg = |k: &str| slow.get(k).cloned().unwrap_or_default();
        let live: i64;
        let (chain_live4, chain_live6);
        if fresh {
            p!("ipblk_rules4", &self.rules_state(4).to_string());
            p!("ipblk_rules6", &self.rules_state(6).to_string());
            if !c4.is_empty() {
                p!("ipblk_chain_name", &c4);
            }
            p!("ipblk_cap_dropped", &cd.to_string());
            p!("ipblk_list_total", &self.list_total().to_string());
            p!("ipblk_pkt4", &self.count_fam(4).max(0).to_string());
            p!("ipblk_pkt6", &self.count_fam(6).max(0).to_string());
            live = self.live_total().max(ap_total);
            p!("ipblk_set_entries", &live.to_string());
            p!("applied_total", &live.to_string());
            chain_live4 = self.ipt_live(4).2;
            chain_live6 = self.ipt_live(6).2;
        } else {
            if slow_age >= 30 {
                self.spawn_self_detached(&["panel-slow-refresh"], &[]);
            }
            let num = |k: &str| {
                let v = sg(k);
                if is_digits(&v) { v } else { "0".into() }
            };
            p!("ipblk_rules4", &num("ipblk_rules4"));
            p!("ipblk_rules6", &num("ipblk_rules6"));
            if !c4.is_empty() {
                p!("ipblk_chain_name", &c4);
            }
            p!("ipblk_cap_dropped", &cd.to_string());
            p!("ipblk_list_total", &num("ipblk_list_total"));
            p!("ipblk_pkt4", &num("ipblk_pkt4"));
            p!("ipblk_pkt6", &num("ipblk_pkt6"));
            live = parse_i64(&sg("ipblk_set_entries")).max(0).max(ap_total);
            p!("ipblk_set_entries", &live.to_string());
            p!("applied_total", &live.to_string());
            chain_live4 = sg("ipblk_chain_live4");
            chain_live6 = sg("ipblk_chain_live6");
        }
        if self.d("ipblock.fallback").is_file() {
            p!("ipblk_fallback", "1");
            p!("ipblk_fallback_reason", &self.fallback_reason());
        } else {
            p!("ipblk_fallback", "0");
            p!("ipblk_fallback_reason", "");
        }
        if !self.enabled2() {
            p!("ipblk_unavailable", "0");
            p!("ipblk_reason", "档位不是第 2 项「IP 拦截」（在上面的下拉里选它，卡里的开关也跟着它）");
        } else if self.d("ipblock.fallback").is_file() {
            p!("ipblk_unavailable", "1");
            p!(
                "ipblk_reason",
                &format!("IP 拦截后端起不来（档位保持 2，443 由守护 QUIC 解析/内核回落拒绝兜底）：{}", self.fallback_reason()),
            );
        } else if bk == "none" {
            p!("ipblk_unavailable", "1");
            p!(
                "ipblk_reason",
                &format!("无可用后端（{}）：IP 层降级，UDP443 由守护 QUIC 解析兜底；点「诊断」看逐项结论", self.backend_all_why()),
            );
        } else if bk == "unknown" {
            p!("ipblk_unavailable", "0");
            p!("ipblk_reason", "后端还没探测过（下轮 sync/apply 时探测并缓存）");
        } else {
            p!("ipblk_unavailable", "0");
            p!("ipblk_reason", "-");
        }
        let nb_raw = self.net_get("net_bypass");
        let nb = if nb_raw.is_empty() { "off".to_string() } else { nb_raw };
        p!("ipblk_net_bypass", &nb);
        p!("ipblk_net_dev", &self.net_get("net_dev"));
        p!("ipblk_net_table", &self.net_get("net_table"));
        p!("ipblk_net_fake", &self.net_get("net_fake"));
        p!("ipblk_net_note", &self.net_get("net_note"));
        p!("ipblk_net_egress", &self.net_get("net_egress"));
        p!("ipblk_net_hijacked", &self.net_get("net_hijacked"));
        p!("ipblk_net_active", &self.net_get("net_active"));
        p!("ipblk_net_verdict", &self.net_verdict());
        p!("ipblk_state_class", &self.state_class());
        p!("ipblk_state_text", &self.state_text(Some(live)));
        let rules = self.app_rules_effective();
        p!("app_uid_allow", &rules.iter().filter(|(_, m)| m == "allow").count().to_string());
        p!("app_uid_block", &rules.iter().filter(|(_, m)| m == "block").count().to_string());
        p!("app_uid_chain4", "NORA_APP_UID");
        p!("app_uid_chain6", "NORA_APP_UID6");
        p!("ipblk_quic_guard", &self.quicguard_get("guard"));
        p!("ipblk_doq_guard", &self.quicguard_get("doq"));
        p!("ipblk_quic_guard_note", &self.quicguard_get("note"));
        p!("ipblk_chain_live4", &chain_live4);
        p!("ipblk_chain_live6", &chain_live6);
        let mut nr = "-".to_string();
        if nb == "fail" {
            let nf = parse_i64(&self.net_get("net_fake")).max(0);
            nr = self.net_get("net_note");
            if nf > 0 {
                nr = format!("解析被代理劫持（已滤掉 {nf} 个假地址）：{}", self.net_get("net_note"));
            }
        }
        p!("ipblk_net_reason", &nr);
        o
    }
    pub fn status(&self) -> String {
        self.status_inner(std::env::var("NORA_STATUS_FRESH").map(|v| !v.is_empty()).unwrap_or(false))
    }
    fn status_inner(&self, fresh: bool) -> String {
        let cache = self.d(".ipblk_status.cache");
        if !fresh {
            if cache.is_file() && mtime_epoch(&self.d("config")) > mtime_epoch(&cache) {
                let _ = std::fs::remove_file(&cache);
                let _ = std::fs::remove_file(self.d(".ipblk_status.cache.ts"));
            }
            if cache.is_file() {
                let ts = parse_i64(&read_lossy(&self.d(".ipblk_status.cache.ts")));
                let age = now_epoch() - ts;
                let body = read_lossy(&cache);
                if age >= 60 {
                    self.spawn_self_detached(&["ipblk-status-refresh"], &[]);
                }
                return body;
            }
            // 冷缓存骨架（不现算，后台单飞刷新）
            self.spawn_self_detached(&["ipblk-status-refresh"], &[]);
            let m = self.mode();
            let applied = parse_i64(&kv_get_file(&self.d("ipblk.apply"), "applied_total")).max(0);
            let err = kv_get_file(&self.d("ipblk.apply"), "apply_error");
            let list = self.list_total().max(0);
            let mut o = format!(
                "ipblk_mode={m}\nipblk_set_entries={applied}\napplied_total={applied}\nipblk_list_total={list}\nipblk_pkt4=0\nipblk_pkt6=0\n"
            );
            match m {
                2 => {
                    if applied > 0 {
                        o.push_str(&format!("ipblk_state_text=解析Initial+IP拦截（内核生效 {applied} 条，状态刷新中）\n"));
                    } else if list > 0 {
                        let err_part = if err.is_empty() { String::new() } else { format!("，上次失败：{err}") };
                        o.push_str(&format!(
                            "ipblk_state_text=解析Initial+IP拦截（清单 {list} 条但内核 0 条，后台收敛灌装中{err_part}）\n"
                        ));
                        let stamp = self.d(".ipblk_panel_ensure.stamp");
                        let at = parse_i64(&read_lossy(&stamp));
                        let up = uptime_s() as i64;
                        if at <= 0 || up - at >= 30 || up < at {
                            write_text(&stamp, &format!("{up}\n"));
                            self.spawn_self_detached(&["mode-converge", "2"], &[]);
                        }
                    } else {
                        o.push_str("ipblk_state_text=解析Initial+IP拦截（清单未就绪，状态刷新中）\n");
                    }
                }
                0 => o.push_str("ipblk_state_text=已关闭\n"),
                _ => o.push_str("ipblk_state_text=拒绝QUIC（档位1）\n"),
            }
            return o;
        }
        let body = self.status_compute(true);
        if !body.is_empty() {
            write_atomic(&cache, &body);
            write_text(&self.d(".ipblk_status.cache.ts"), &format!("{}\n", now_epoch()));
            return body;
        }
        read_lossy(&cache)
    }
    pub fn status_refresh(&self) -> String {
        let lock = self.d(".ipblk_status.lock");
        if std::fs::create_dir(&lock).is_err() {
            let owner = read_lossy(&lock.join("owner"));
            let pid: i32 = owner.trim().parse().unwrap_or(0);
            let age = now_epoch() - mtime_epoch(&lock);
            if pid > 0 && pid_alive(pid) && age <= 60 {
                return "ok".into();
            }
            let _ = std::fs::remove_dir_all(&lock);
            if std::fs::create_dir(&lock).is_err() {
                return "ok".into();
            }
        }
        write_text(&lock.join("owner"), &format!("{}\n", std::process::id()));
        // 先跑 panel-slow-refresh 落 .status_slow.env，再 FRESH 落状态缓存
        let exe = self.self_exe().to_string_lossy().into_owned();
        self.run_env(&exe, &["panel-slow-refresh"], None, &[], Some(Duration::from_secs(120)));
        self.status_inner(true);
        let _ = std::fs::remove_dir_all(&lock);
        "ok".into()
    }
    pub fn diag(&self) -> String {
        let bk = self.backend_cached();
        let mut o = format!("{}\n", self.backend_label(&bk));
        let bf = self.d("ipblk.backend");
        match self.which("iptables") {
            Some(p) => {
                o.push_str(&format!("path_iptables={}\n", p.display()));
                o.push_str(&format!("iptables_version={}\n", self.ipt_w("iptables", "5", "filter", &["--version"]).first_line()));
                o.push_str(match kv_get_file(&bf, "probe4").as_str() {
                    "ok" => "probe_iptables=ok（探测缓存：建链并往 OUTPUT 挂跳转都成功）\n",
                    "fail" => "probe_iptables=fail（探测缓存：能执行 iptables，但建链或挂跳转被内核拒了）\n",
                    _ => "probe_iptables=unknown（还没探测过，下轮 sync/apply 时探测并缓存）\n",
                });
            }
            None => {
                o.push_str("path_iptables=命令缺失（PATH 与 /system/bin、/system/xbin、/vendor/bin 里都没有）\nprobe_iptables=fail（命令缺失）\n");
            }
        }
        match self.which("ip6tables") {
            Some(p) => {
                o.push_str(&format!("path_ip6tables={}\n", p.display()));
                o.push_str(&format!("ip6tables_version={}\n", self.ipt_w("ip6tables", "5", "filter", &["--version"]).first_line()));
                o.push_str(match kv_get_file(&bf, "probe6").as_str() {
                    "ok" => "probe_iptables6=ok（探测缓存：建链通过）\n",
                    "fail" => "probe_iptables6=fail（探测缓存：建链失败，v6 这条不会挂）\n",
                    _ => "probe_iptables6=unknown（还没探测过）\n",
                });
            }
            None => o.push_str("path_ip6tables=命令缺失（IPv4 照常工作，只是不拦 IPv6）\n"),
        }
        o.push_str(&format!("mode={}\n", self.mode()));
        o.push_str(&format!("scope={SCOPE}（tcp/udp 25 端口，与 QUIC alt-https 表一致）\n"));
        o.push_str(&format!("max={}\n", self.max()));
        o.push_str(&format!("list4={}\n", self.gather(4).len()));
        o.push_str(&format!("list6={}\n", self.gather(6).len()));
        o.push_str(&format!("chain4={}\n", self.ichain(4)));
        o.push_str(&format!("chain6={}\n", self.ichain(6)));
        o.push_str(&format!("chain_active={}\n", self.ipt_active(4)));
        o.push_str(&format!("drop4={}\n", self.count_fam(4)));
        o.push_str(&format!("drop6={}\n", self.count_fam(6)));
        for k in ["net_bypass", "net_dev", "net_table", "net_fake", "net_note", "net_egress", "net_hijacked"] {
            o.push_str(&format!("{k}={}\n", self.net_get(k)));
        }
        o.push_str(&format!("net_verdict={}\n", self.net_verdict()));
        for k in ["net_pref", "net_gw", "net_src", "net_nat", "net_mark"] {
            o.push_str(&format!("{k}={}\n", self.net_get(k)));
        }
        o.push_str(&format!("state_class={}\n", self.state_class()));
        o.push_str(&format!("state_text={}\n", self.state_text(None)));
        o.push_str(&format!("chain_official4={}\n", self.ichain(4)));
        o.push_str(&format!("chain_official6={}\n", self.ichain(6)));
        o.push_str(&format!("chain_live4={}\n", self.ipt_active(4)));
        o.push_str(&format!("chain_live6={}\n", self.ipt_active(6)));
        o.push_str(&format!("quic_guard={}\n", self.quicguard_get("guard")));
        o.push_str(&format!("doq_guard={}\n", self.quicguard_get("doq")));
        o.push_str(&format!("quic_guard_note={}\n", self.quicguard_get("note")));
        o.push_str(&format!("net_domain={}\n", self.net_get("net_probe_domain")));
        o.push_str(&format!("probe_direct={}\n", self.net_get("net_probe_direct")));
        o.push_str(&format!("probe_bypass={}\n", self.net_get("net_probe_bypass")));
        o.push_str(&format!(
            "netcheck=要现场再跑一次解析自检（临时挂规则、跑完自动拆）：{} netcheck\n",
            self.self_exe().display()
        ));
        o.push_str(&format!("backend={bk}\n"));
        o.push_str(&format!("backend_label={}\n", self.backend_label(&bk)));
        o.push_str(&format!("fallback_backend={}\n", self.fallback_cached()));
        {
            let pe = self.proxy_exempt();
            o.push_str(&format!(
                "box_present={} box_mode={} proxy_uids={:?} proxy_marks={:?} evidence={}\n",
                pe.present as u8,
                pe.mode.word(),
                pe.uids,
                pe.marks,
                pe.evidence
            ));
        }
        o.push_str(&format!("probe_ipset={}（{}）\n", kv_get_file(&bf, "probe_ipset"), self.backend_why("ipset")));
        o.push_str(&format!("probe_nft={}（{}）\n", kv_get_file(&bf, "probe_nft"), self.backend_why("nft")));
        o.push_str(&format!("probe_iptables_why={}\n", self.backend_why("iptables")));
        o
    }
}

// ================= dispatch =================

/// iprev-*/ipblk-*/netcheck/quic-residue-clean/mode-converge 入口。
/// 输出与退出码对齐 adblock.sh dispatch（ipblk.sh missing 分支已不存在：
/// 本体就在二进制里）。
pub fn dispatch(cmd: &str, args: &[String]) -> i32 {
    let ctx = Ctx::resolve();
    let arg0 = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "iprev-ensure" | "ipblk-ensure" => {
            if !ctx.master_enabled() {
                ctx.off();
                println!("ok disabled");
                return 0;
            }
            let ok = ctx.ensure();
            ctx.quic_guard(false);
            if ok {
                println!("ok");
                0
            } else {
                1
            }
        }
        "mode-converge" => match arg0 {
            "0" | "1" | "2" => {
                ctx.mode_converge(arg0.parse().unwrap());
                println!("ok");
                0
            }
            _ => {
                println!("error: bad mode");
                1
            }
        },
        "iprev-tick" | "ipblk-tick" => {
            if ctx.maintain_active() {
                println!("ok maintain");
                return 0;
            }
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            if ctx.tick_wrap() {
                println!("ok");
                0
            } else {
                1
            }
        }
        "iprev-boot" | "ipblk-boot" => {
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            ctx.boot();
            0
        }
        "quic-residue-clean" => {
            println!("{}", ctx.quic_residue_clean());
            0
        }
        "iprev-status" | "ipblk-status" => {
            print!("{}", ctx.status());
            0
        }
        "ipblk-status-refresh" => {
            println!("{}", ctx.status_refresh());
            0
        }
        "iprev-sync" | "ipblk-sync" => {
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            if ctx.sync() {
                println!("ok");
                0
            } else {
                1
            }
        }
        "iprev-refresh" | "ipblk-refresh" => {
            if !ctx.master_enabled() {
                println!("error: ENABLED!=1（总开关关着，不刷新 IP 层）");
                return 1;
            }
            let (ok, line) = ctx.refresh();
            println!("{line}");
            if ok { 0 } else { 1 }
        }
        "iprev-worker" | "ipblk-worker" => {
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            ctx.refresh_worker()
        }
        "iprev-guard" | "ipblk-guard" => {
            if ctx.maintain_active() {
                println!("ok maintain");
                return 0;
            }
            if !ctx.master_enabled() {
                ctx.quic_guard(false);
                println!("ok disabled");
                return 0;
            }
            println!("{}", ctx.empty_guard(if arg0.is_empty() { "auto" } else { arg0 }));
            ctx.quic_guard(true);
            0
        }
        "iprev-restore" | "ipblk-restore" => {
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            ctx.apply();
            println!("ok");
            0
        }
        "ipblk-apply" => {
            if ctx.apply() {
                println!("ok");
                0
            } else {
                1
            }
        }
        "iprev-off" | "ipblk-off" => {
            ctx.off();
            println!("ok");
            0
        }
        "iprev-flush" | "ipblk-flush" => {
            println!("{}", ctx.flush());
            0
        }
        "iprev-backend" | "ipblk-backend" => {
            if !ctx.master_enabled() {
                println!("ok disabled");
                return 0;
            }
            println!("{}", ctx.backend());
            0
        }
        "iprev-diag" | "ipblk-diag" => {
            print!("{}", ctx.diag());
            0
        }
        "netcheck" | "iprev-netcheck" | "ipblk-netcheck" => {
            if !ctx.master_enabled() {
                println!("error: ENABLED!=1（总开关关着，不做旁路自检）");
                return 1;
            }
            ctx.netcheck()
        }
        "ipblk-app-sync" => {
            if ctx.app_sync() {
                println!("ok");
                0
            } else {
                1
            }
        }
        "ipblk-quic-guard" => {
            ctx.quic_guard(arg0 == "fast");
            println!("ok");
            0
        }
        _ => {
            println!("error: unknown command");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_ctx(name: &str) -> Ctx {
        let base = std::env::temp_dir().join(format!("nora-ipblk-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let data = base.join("data");
        crate::paths::ensure_layout(&data);
        Ctx::with_dirs(base.clone(), data.clone(), data.join("lists"))
    }

    #[test]
    fn cksum_matches_posix() {
        // shell 格式 "<crc>-<len>"（cksum | awk '{print $1"-"$2}'）
        assert_eq!(cksum_bytes(b""), "4294967295-0");
        assert_eq!(cksum_bytes(b"a"), "1220704766-1");
        assert_eq!(cksum_bytes(b"hello\n"), "3015617425-6");
    }

    #[test]
    fn gather_v4_merges_siblings_only() {
        let list = "4\t1.2.3.0\n4\t1.2.3.1\n4\t1.2.3.2\n4\t1.2.3.3\n4\t5.6.7.8\n4\t5.6.7.8\n";
        assert_eq!(gather_cidrs(list, false, 8192), vec!["1.2.3.0/30", "5.6.7.8/32"]);
        // 非兄弟不合并（绝不扩大范围）
        let list = "4\t1.2.3.1\n4\t1.2.3.2\n";
        assert_eq!(gather_cidrs(list, false, 8192), vec!["1.2.3.1/32", "1.2.3.2/32"]);
    }

    #[test]
    fn gather_rejects_bad_and_truncates() {
        let list = "4\t01.2.3.4\n4\t0.0.0.0\n4\t999.1.1.1\n6\t1.2.3.4\n4\t9.9.9.9\nx\t8.8.8.8\n4\t7.7.7.7\n";
        assert_eq!(gather_cidrs(list, false, 8192), vec!["7.7.7.7/32", "9.9.9.9/32"]);
        // r201: 聚合后截断 + 等距抽样含高段
        let mut list = String::new();
        for i in 0..100u32 {
            list.push_str(&format!("4\t{}.1.1.1\n", i + 1));
        }
        let out = gather_cidrs(&list, false, 10);
        assert_eq!(out.len(), 10);
        assert!(out.iter().any(|s| s.starts_with("91.")), "{out:?}");
        // 聚合块优先全留
        let list = "4\t1.2.3.0\n4\t1.2.3.1\n4\t1.2.3.2\n4\t1.2.3.3\n4\t9.9.9.9\n4\t8.8.8.8\n";
        let out = gather_cidrs(list, false, 2);
        assert!(out.contains(&"1.2.3.0/30".to_string()), "{out:?}");
    }

    #[test]
    fn gather_v6_expanded_and_mapped() {
        let list = "6\t2001:db8::1\n6\t2001:db8::0\n6\t1.2.3.4\n6\t::\n";
        let out = gather_cidrs(list, true, 8192);
        assert_eq!(out, vec!["0:0:0:0:0:ffff:102:304/128", "2001:db8:0:0:0:0:0:0/127"]);
    }

    #[test]
    fn app_rules_last_wins_and_filters() {
        let ctx = tmp_ctx("app");
        write_text(
            &ctx.d("app_rules.tsv"),
            "com.a 10123 allow\ncom.b 10123 block\ncom.c 9999 block\nbad line\ncom.d 10456 bogus\n# com.e 10789 block\ncom.f 10200 allow\r\n",
        );
        assert_eq!(
            ctx.app_rules_effective(),
            vec![(10123, "block".to_string()), (10200, "allow".to_string())]
        );
        assert_eq!(ctx.app_sig(), ctx.app_sig());
    }

    #[test]
    fn validators() {
        assert_eq!(valid_chain("NORA_AD_IP", "DEF"), "NORA_AD_IP");
        assert_eq!(valid_chain("bad-chain!", "DEF"), "DEF");
        assert_eq!(valid_chain(&"A".repeat(29), "DEF"), "DEF");
        assert!(valid_ip("223.5.5.5"));
        assert!(valid_ip("2400:3200::1"));
        assert!(!valid_ip("999.1.1.1"));
        assert!(!valid_ip(""));
        assert!(is_bogus_ip("198.18.0.5"));
        assert!(is_bogus_ip("100.64.1.1"));
        assert!(is_bogus_ip("::ffff:127.0.0.1"));
        assert!(is_bogus_ip("2001:db8::1"));
        assert!(is_bogus_ip(""));
        assert!(!is_bogus_ip("223.5.5.5"));
        assert!(!is_bogus_ip("2400:3200::1"));
    }

    #[test]
    fn bucket_subchain_names() {
        let (pat, kind) = bucket_pat("NORA_AD_IP");
        assert_eq!(pat, "NORA_AD_IP");
        assert_eq!(kind, 'a');
        assert!(is_subchain("NORA_AD_IP_a3f", "NORA_AD_IP"));
        assert!(is_subchain("NORA_AD_IP_t3f", "NORA_AD_IP_t"));
        assert!(!is_subchain("NORA_AD_IP_t3f", "NORA_AD_IP"));
        assert!(!is_subchain("NORA_AD_IP_t", "NORA_AD_IP"));
        assert!(!is_subchain("NORA_AD_IP6_a3f", "NORA_AD_IP"));
        assert!(!is_subchain("NORA_AD_IP_axyz", "NORA_AD_IP"));
    }

    #[test]
    fn fill_content_exemptions_and_dispatch() {
        let cidrs: Vec<String> = (0..3).map(|i| format!("1.2.3.{i}/32")).collect();
        let app = vec![(10123, "allow".to_string()), (10456, "block".to_string())];
        let pe = ProxyExempt {
            present: true,
            mode: crate::boxproxy::ProxyMode::Tproxy,
            uids: vec![0, 10381],
            marks: vec![16777216, 33554432, 50331648],
            evidence: "tproxy-target".into(),
        };
        let (content, used) = ipt_fill_content("NORA_AD_IP", 4, &cidrs, &app, &pe);
        // 豁免头顺序：mark+uid0 RETURN → uid(0/Box) RETURN →
        // app owner → DROP → 分发。mark 必须带 owner uid0, app
        // 包带 TPROXY mark 不得绕 IP DROP。
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines[0], "*filter");
        assert!(lines[1].starts_with(":NORA_AD_IP -"));
        for l in lines.iter().filter(|l| l.contains("--mark")) {
            assert!(l.contains("-m owner --uid-owner 0 -j RETURN"), "mark exempt must be uid0-only: {l}");
        }
        assert!(!content.contains("--mark 16777216/16777216 -j RETURN"), "{content}");
        let pos = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap();
        assert!(pos("--mark 16777216") < pos("-A NORA_AD_IP -m owner --uid-owner 0 -j RETURN"));
        assert!(pos("-A NORA_AD_IP -m owner --uid-owner 0 -j RETURN") < pos("--uid-owner 10381"));
        assert!(pos("--uid-owner 10381") < pos("--uid-owner 10123"));
        assert!(pos("--uid-owner 10123 -j RETURN") < pos("--uid-owner 10456"));
        assert!(pos("--uid-owner 10456") < pos("-d 0.0.0.0/4 -j"));
        // 分发目标子链都在 used 里且有链声明
        for u in &used {
            assert!(content.contains(&format!(":{u} -")), "missing chain decl {u}");
        }
        assert!(content.trim_end().ends_with("COMMIT"));
        // 核心不在：mark 豁免不装，只剩 uid0（三认门控）
        let pe_off = ProxyExempt {
            present: false,
            mode: crate::boxproxy::ProxyMode::Absent,
            uids: vec![0],
            marks: Vec::new(),
            evidence: String::new(),
        };
        let (content_off, _) = ipt_fill_content("NORA_AD_IP", 4, &cidrs, &app, &pe_off);
        assert!(!content_off.contains("--mark"), "{content_off}");
        assert!(content_off.contains("--uid-owner 0 -j RETURN"));
        assert!(!content_off.contains("10381"));
        assert_ne!(pe.sig(), pe_off.sig());
    }

    #[test]
    fn cfg_mode_master_roundtrip() {
        let ctx = tmp_ctx("cfg");
        assert!(ctx.master_enabled());
        assert_eq!(ctx.mode(), 1);
        write_text(&ctx.d("config"), "ENABLED=0\nIPBLK_MODE=2\nIPBLK_MODE=0\n");
        assert!(!ctx.master_enabled());
        assert_eq!(ctx.mode(), 0); // 重复键末行胜
        ctx.mode_set(2);
        assert_eq!(ctx.mode(), 2);
        assert_eq!(ctx.cfg_or("QUIC_MODE", ""), "2");
        assert_eq!(ctx.cfg_or("IPBLOCK_ENABLE", ""), "1");
        assert_eq!(ctx.cfg_or("QUIC_FILTER", ""), "1");
        ctx.mode_set(0);
        assert_eq!(ctx.cfg_or("IPBLOCK_ENABLE", ""), "0");
        // 显式空值不退默认表（cfg_or 退调用方默认）
        write_text(&ctx.d("config"), "ENABLED=\n");
        assert!(ctx.master_enabled());
    }

    #[test]
    fn backend_cache_version_gate() {
        let ctx = tmp_ctx("bk");
        assert_eq!(ctx.backend_cached(), "unknown");
        write_text(&ctx.d("ipblk.backend"), "cache_ver=2\nbackend=ipset\n");
        assert_eq!(ctx.backend_cached(), "unknown");
        write_text(&ctx.moddir.join("module.prop"), "versionCode=302\n");
        write_text(
            &ctx.d("ipblk.backend"),
            &format!("cache_ver={BACKEND_CACHE_VER}\nmodule_code=302\nbackend=iptables\nprobe4=ok\nprobe6=fail\nprobe_ipset=fail\nprobe_nft=fail\n"),
        );
        assert_eq!(ctx.backend_cached(), "iptables");
        assert!(ctx.ipt6_cached() == false);
        // r155: 旧缓存 backend=ebpf 作废（cache_ver 已升 v5，
        // 即使伪造新 ver+module_code 也不认 ebpf）
        write_text(
            &ctx.d("ipblk.backend"),
            &format!("cache_ver={BACKEND_CACHE_VER}\nmodule_code=302\nbackend=ebpf\nfallback_backend=ipset\nprobe_ipset=ok\nprobe_nft=fail\nipt6=1\n"),
        );
        assert_eq!(ctx.backend_cached(), "unknown");
        assert_eq!(ctx.fallback_cached(), "unknown");
        // 旧 ver（v4）缓存整体作废重探
        write_text(
            &ctx.d("ipblk.backend"),
            "cache_ver=4\nmodule_code=302\nbackend=ipset\nprobe_ipset=ok\nprobe_nft=fail\n",
        );
        assert_eq!(ctx.backend_cached(), "unknown");
    }

    #[test]
    fn apply_mark_and_off_tombstone() {
        std::env::set_var("NORA_NO_DETACH", "1");
        let ctx = tmp_ctx("mark");
        ctx.apply_mark("error", "灌装失败");
        let body = read_lossy(&ctx.d("ipblk.apply"));
        assert!(body.contains("state_class=error"));
        assert!(body.contains("apply_note=灌装失败"));
        assert!(body.contains("applied_total=0"));
    }

    #[test]
    fn status_compute_slow_cache_path() {
        std::env::set_var("NORA_NO_DETACH", "1");
        let ctx = tmp_ctx("status");
        write_text(&ctx.d("config"), "ENABLED=1\nIPBLK_MODE=2\n");
        write_text(
            &ctx.d("ipblk.apply"),
            "applied_total=937\napplied_total=0\nchain4=NORA_AD_IP\ncap_dropped=3\nbad-key!=x\nstate_class=running\n",
        );
        // 无慢缓存：生效数退 apply 真值，不假报 0；applied_total 只出一份
        let out = ctx.status_compute(false);
        assert_eq!(out.matches("applied_total=").count(), 1);
        assert!(out.contains("applied_total=937"));
        assert!(out.contains("ipblk_chain_name=NORA_AD_IP"));
        assert!(out.contains("ipblk_cap_dropped=3"));
        assert!(!out.contains("bad-key"));
        assert!(out.contains("ipblk_mode=2"));
        assert!(out.contains("ipblk_fallback=0"));
    }

    #[test]
    fn status_cold_skeleton() {
        std::env::set_var("NORA_NO_DETACH", "1");
        let ctx = tmp_ctx("skel");
        write_text(&ctx.d("config"), "ENABLED=1\nIPBLK_MODE=1\n");
        let out = ctx.status_inner(false);
        assert!(out.contains("ipblk_mode=1"));
        assert!(out.contains("拒绝QUIC（档位1）"));
    }

    #[test]
    fn net_put_get_whitelist() {
        let ctx = tmp_ctx("net");
        ctx.net_put("net_fake", "12");
        assert_eq!(ctx.net_get("net_fake"), "12");
        ctx.net_put("bad-key!", "x");
        assert_eq!(ctx.net_get("bad-key!"), "");
        ctx.net_put("net_note", "a\nb=c");
        assert!(!ctx.net_get("net_note").contains('\n'));
    }

    #[test]
    fn domain_base_cache() {
        let ctx = tmp_ctx("base");
        write_text(&ctx.listdir.join("blocklist.txt"), "# comment\na.com\nb.com\n\n  c.com\n");
        assert_eq!(ctx.domain_base(), 3);
        assert_eq!(ctx.domain_base(), 3);
    }

    #[test]
    fn nslookup_answer_skips_server_address() {
        // 诊断2027: 出口死时 busybox 只打服务器头，旧解析拿
        // 223.5.5.5 当应答报 ok；现必须返回空。
        let dead = "Server:    223.5.5.5\nAddress 1: 223.5.5.5\n\nnslookup: can't resolve 'ad.doubleclick.net'\n";
        assert_eq!(nslookup_answer(dead, "223.5.5.5"), "");
        let ok = "Server:    223.5.5.5\nAddress 1: 223.5.5.5\n\nName:      ad.doubleclick.net\nAddress 1: 142.250.72.14\nAddress 2: 2404:6800:4008:c07::8e\n";
        assert_eq!(nslookup_answer(ok, "223.5.5.5"), "142.250.72.14");
        // 应答恰等于上游（金丝雀解析到 DNS 自身）不算活
        let self_ans = "Server: 119.29.29.29\nAddress 1: 119.29.29.29\nName: x.example\nAddress 1: 119.29.29.29\n";
        assert_eq!(nslookup_answer(self_ans, "119.29.29.29"), "");
        assert_eq!(nslookup_answer("", "223.5.5.5"), "");
    }

    #[test]
    fn daemon_apply_gate_freshness() {
        let now = 1_797_596_678; // 2026-12-18 20:24:38 +08
        assert!(daemon_apply_in_progress("applying", now - 10, now));
        assert!(daemon_apply_in_progress("applying", now + 5, now)); // 时钟回拨
        assert!(!daemon_apply_in_progress("applying", now - 300, now)); // 陈旧
        assert!(!daemon_apply_in_progress("applying", 0, now));
        assert!(!daemon_apply_in_progress("", now - 10, now));
        assert!(!daemon_apply_in_progress("selfhealed", now - 10, now));
    }

    #[test]
    fn abort_retry_due_and_backoff() {
        let epoch = 1_797_596_678;
        // 诊断2027 形态: 熔断 + list=1009，5 分钟后可短重试
        assert!(abort_retry_due("dns_egress_dead_abort", epoch, 1009, epoch + 300));
        assert!(!abort_retry_due("dns_egress_dead_abort", epoch, 1009, epoch + 299));
        // 清单健康（万级）熔断不短重试，等正常周期
        assert!(!abort_retry_due("dns_egress_dead_abort", epoch, 12775, epoch + 3600));
        assert!(abort_retry_due("dns_block_hijack_abort", epoch, 937, epoch + 600));
        assert!(abort_retry_due("dns_mass_fail_abort", epoch, 0, epoch + 600));
        assert!(!abort_retry_due("ok", epoch, 1009, epoch + 3600));
        assert!(!abort_retry_due("budget_exhausted", epoch, 1009, epoch + 3600));
        assert!(!abort_retry_due("dns_egress_dead_abort", 0, 1009, epoch + 3600));
        assert_eq!(abort_retry_interval(0), 300);
        assert_eq!(abort_retry_interval(1), 600);
        assert_eq!(abort_retry_interval(2), 1200);
        assert_eq!(abort_retry_interval(3), 2400);
        assert_eq!(abort_retry_interval(4), 3600);
        assert_eq!(abort_retry_interval(99), 3600);
    }

    #[test]
    fn parse_output_jumps_r213() {
        let dump = "-P OUTPUT ACCEPT\n\
-A OUTPUT -p tcp -m tcp --dport 443 -j NORA_AD_IP\n\
-A OUTPUT -p udp -m udp --dport 443 -j NORA_AD_IP\n\
-A OUTPUT -p tcp -m tcp --dport 8443 -j OTHER\n\
-A OUTPUT -j NORA_ADBLOCK_REJ\n\
-A NORA_AD_IP -j DROP\n";
        let have = parse_output_jumps(dump, "NORA_AD_IP");
        assert!(have.contains(&("tcp".to_string(), 443)));
        assert!(have.contains(&("udp".to_string(), 443)));
        assert!(!have.contains(&("tcp".to_string(), 8443)));
        assert_eq!(have.len(), 2);
    }

    #[test]
    fn dispatch_bad_mode() {
        std::env::set_var("NORA_NO_DETACH", "1");
        assert_eq!(dispatch("mode-converge", &["9".to_string()]), 1);
        assert_eq!(dispatch("ipblk-nope", &[]), 1);
    }

    #[test]
    fn proxy_mark_exempt_uid0_all_backends() {
        // 四后端同一口径: 分桶/xdirect restore 行、ipset 头
        // 期望行 (-S hex)、nft 行都必须 mark+uid0, 无 uid 版
        // 不得出现 (app TPROXY 包绕 IP DROP 的漏)。
        assert_eq!(
            proxy_mark_return_line("NORA_AD_IP", 16777216),
            "-A NORA_AD_IP -m mark --mark 16777216/16777216 -m owner --uid-owner 0 -j RETURN"
        );
        assert_eq!(
            proxy_mark_head_line("NORA_AD_IP", 16777216),
            "-A NORA_AD_IP -m mark --mark 0x1000000/0x1000000 -m owner --uid-owner 0 -j RETURN"
        );
        assert_eq!(
            nft_proxy_mark_rule("nora_quic_ip", 33554432),
            "add rule inet nora_quic_ip output meta mark & 33554432 == 33554432 meta skuid 0 accept"
        );
        // ipset 头清理: 旧无 uid / 新 mark+uid0 / 纯 owner 三
        // 形态都生成对应删除规格, DROP 与别链不动, 重复去重。
        let listing = "-N NORA_AD_IP\n\
            -A NORA_AD_IP -m mark --mark 0x1000000/0x1000000 -j RETURN\n\
            -A NORA_AD_IP -m mark --mark 0x2000000/0x2000000 -m owner --uid-owner 0 -j RETURN\n\
            -A NORA_AD_IP -m mark --mark 0x2000000/0x2000000 -m owner --uid-owner 0 -j RETURN\n\
            -A NORA_AD_IP -m owner --uid-owner 10381 -j RETURN\n\
            -A NORA_AD_IP -m owner --uid-owner 10456 -j DROP\n\
            -A OTHER -m mark --mark 0x1000000/0x1000000 -j RETURN\n\
            -A NORA_AD_IP -p udp -m multiport --dports 443,8443 -m set --match-set NORA_AD_IP dst -j DROP\n";
        let specs: Vec<String> = exempt_head_delete_specs(listing, "NORA_AD_IP")
            .iter()
            .map(|s| s.join(" "))
            .collect();
        assert_eq!(
            specs,
            vec![
                "-D NORA_AD_IP -m mark --mark 0x1000000/0x1000000 -j RETURN",
                "-D NORA_AD_IP -m mark --mark 0x2000000/0x2000000 -m owner --uid-owner 0 -j RETURN",
                "-D NORA_AD_IP -m owner --uid-owner 10381 -j RETURN",
            ]
        );
    }
}
