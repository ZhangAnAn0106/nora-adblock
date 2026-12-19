//! r122 第二批：云端规则下载编排 Rust 化（update-rules / probe-sources /
//! sources-progress / cloud-watchdog），与 adblock.sh 现有实现兼容：
//! stdout 文案、cloud_status.txt / cloud_progress*.txt 字段与顺序、
//! .cloud_update.lock holder 格式、心跳、src_probe_cache /
//! src_probe_ms_<route>.cache、.cloud_fp 指纹与解析缓存、.src_last_ok、
//! .route_last_ok、rules_sync.state、reload.trigger、.cloud_cleared
//! 清除时机、失败保旧名单、partial 沿用旧白名单，全部按 shell 口径。
//!
//! 集成（父 agent 在 main.rs 做，本文件不改其它文件）：
//!   mod cloud;
//!   "update-rules" => cloud::update_rules_cmd(&args[2..]),
//!   "probe-sources" => cloud::probe_sources_cmd(),
//!   "sources-progress" => cloud::sources_progress_cmd(),
//!   "cloud-watchdog" => cloud::cloud_watchdog_cmd(&args[2..]),
//! 并把 hot.rs 的 update-rules-bg / probe-sources-bg 后台 wrapper 里的
//! `sh adblock.sh update-rules|probe-sources` 换成本 exe 同名子命令
//! （wrapper 的 owner/done/验 token 删锁语义不变）。本文件内部拉起的
//! 看门狗走 `<exe> --detach -- <exe> cloud-watchdog <pid> <end> <max>`，
//! 依赖上面这条 dispatch；dispatch 未接时看门狗子命令会落进 daemon
//! 默认分支——集成时四条必须一起接，不可只接 update-rules。
//!
//! 与 shell 的已知不等价处（均为安全回退，绝不假成功）：
//! 1. 下载全自研全 Rust：进程内 crate::fetch::fetch_https /
//!    probe_https（自研 DNS 池 + rustls，https-only、重定向不降级、
//!    egress mark、gzip/deflate 解压、8MB 解压后上限），不再调
//!    curl/wget、不再子进程调自身 fetch/probe 子命令、不再有 .hdr
//!    头文件；etag/src_time 直接取响应头。失败分类 kind/detail
//!    语义与 shell 时代一致，分类依据是自研 fetch 的错误文案。
//!    线路顺序/名单合并/护栏逻辑不变。
//! 2. 解析恒走 crate::parsecmd::parse_rules_file（我们就是 BIN 本身），
//!    不再有 shell 的 awk 回落；src_*_parse 因此只会是 rust/cached/diff，
//!    不会出现 awk。护栏丢弃数 parsecmd 只打 stderr、不回传，shell 里
//!    PARSE_GUARD_DROP 也只计数不用，不影响状态文件。
//! 3. sha256sum 外部命令改为本文件内实现（无新依赖），指纹仍是
//!    原始下载 sha256 前 16 位，与 shell 提交的 .cloud_fp 互通。
//! 4. 下载进度监控由进程内线程写 cloud_progress_<kind>.txt（shell 是
//!    detached sh -c 轮询文件大小）；字段/3 秒节奏/总量估算一致，
//!    进程被杀时线程随进程消失，不留孤儿监控。
//! 5. block/allow 并行与测速并行用线程（shell 子 shell）；路线切换、
//!    代理等待在各自 kind 内独立，与 shell 子 shell 语义一致。测速
//!    排序结果进程内缓存（shell 落 ordered_*.txt 临时文件），对外
//!    文件（ms 缓存）不变。
//! 6. DoH 同步延长 _upd_end 只放宽 fetch 预算、看门狗仍按原 deadline
//!    杀进程——这是 shell 现有行为（看门狗 armed 时已定死），照抄不改。
//! 7. ecom-guard 已走本 exe legacy 子命令 self-exec（不再 spawn
//!    ecom-guard.sh）；restart 仍按 shell 原样拉起
//!    （sh "$MODDIR/adblock.sh" ...）；mode-converge 已走本 exe
//!    ipblk 本体子命令。
//! 8. DATA/LISTDIR/MODDIR 推导与 panel.rs/hot.rs 一致（NORA_MODDIR /
//!    NORA_DATA_DIR / NORA_ADBLOCK_DIR / NORA_LIST_DIR 覆盖，否则
//!    exe 所在目录为 MODDIR、其 data/ 为 DATA 与 LISTDIR），与 shell
//!    的 $MODDIR/data 口径相同；paths::data_dir() 的写死默认只在
//!    exe 不在模块目录时与 shell 分叉，故不直接用它。
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ---------- 上下文与基础工具 ----------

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
fn self_exe(m: &Path) -> PathBuf {
    crate::util::self_exe_path(&m.join("nora-adblockd"))
}

struct Ctx {
    moddir: PathBuf,
    data: PathBuf,
    listdir: PathBuf,
    cfg: HashMap<String, String>,
}
impl Ctx {
    fn new() -> Ctx {
        let moddir = moddir();
        let data = env_path("NORA_DATA_DIR")
            .or_else(|| env_path("NORA_ADBLOCK_DIR"))
            .unwrap_or_else(|| moddir.join("data"));
        let listdir = env_path("NORA_LIST_DIR").unwrap_or_else(|| data.join("lists"));
        // cfg_get 语义：$DATA/config 优先、缺键退包内默认表、重复键
        // 末行优先、显式空值不退默认（map 覆盖天然如此）；同文件只读一遍。
        let cfg_user = data.join("config");
        let cfg_default = moddir.join("data/config");
        let same = cfg_user == cfg_default
            || (cfg_user.exists()
                && cfg_default.exists()
                && std::fs::canonicalize(&cfg_user).ok()
                    == std::fs::canonicalize(&cfg_default).ok());
        let mut cfg = HashMap::new();
        if !same {
            parse_cfg_into(&cfg_default, &mut cfg);
        }
        parse_cfg_into(&cfg_user, &mut cfg);
        Ctx {
            moddir,
            data,
            listdir,
            cfg,
        }
    }
    fn cfg_get(&self, k: &str) -> String {
        self.cfg.get(k).cloned().unwrap_or_default()
    }
    fn cfg_get_or(&self, k: &str, d: &str) -> String {
        match self.cfg.get(k) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => d.to_string(),
        }
    }
    fn cloud_status(&self) -> PathBuf {
        self.data.join("run/cloud_status.txt")
    }
    fn sources(&self) -> PathBuf {
        self.data.join("lists/rule_sources.txt")
    }
    fn module_prop_kv(&self) -> HashMap<String, String> {
        parse_kv_first(&self.moddir.join("module.prop"))
    }
}
fn parse_cfg_into(path: &Path, map: &mut HashMap<String, String>) {
    let Some(text) = read_lossy(path) else { return };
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
fn trim_cfg(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t' || c == '\r')
}
/// key=value 首行优先（grep -m1 口径，cloud_status/module.prop 用）。
fn parse_kv_first(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(text) = read_lossy(path) {
        for line in text.lines() {
            if let Some(eq) = line.find('=') {
                map.entry(line[..eq].to_string())
                    .or_insert_with(|| line[eq + 1..].trim_end_matches('\r').to_string());
            }
        }
    }
    map
}
fn kv_get(map: &HashMap<String, String>, k: &str) -> String {
    map.get(k).cloned().unwrap_or_default()
}
fn read_lossy(p: &Path) -> Option<String> {
    std::fs::read(p)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}
fn read_lossy_or_empty(p: &Path) -> String {
    read_lossy(p).unwrap_or_default()
}
fn now_epoch() -> i64 {
    crate::sys::now_unix()
}
/// nora_now：本地时间；年份 <2024 写 clock-not-ready(+开机秒数)。
fn nora_now() -> String {
    let epoch = now_epoch();
    let (y, ..) = crate::tz::local_parts(epoch);
    if y < 2024 {
        format!("clock-not-ready(+{}s)", crate::sys::uptime_secs())
    } else {
        crate::tz::format_local(epoch)
    }
}
fn daemon_log(data: &Path, msg: &str) {
    let line = format!("{} {}\n", nora_now(), msg);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data.join("log/daemon.log"))
    {
        let _ = f.write_all(line.as_bytes());
    }
}
fn token() -> String {
    let r = crate::sys::random_u16();
    format!(
        "{}-{}-{:04x}{:04x}",
        std::process::id(),
        now_epoch(),
        r,
        crate::sys::random_u16()
    )
}
fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    // 僵尸不算活（shell kill -0 对僵尸也成功，但锁 holder 是僵尸时
    // 更新早已结束，回收才是对的；hot.rs 同口径只看 /proc 存在，
    // 这里多判一步状态，方向是更早回收死锁、不误抢活锁）。
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => {
            let state = s
                .rfind(')')
                .and_then(|i| s[i + 2..].split_whitespace().next());
            state.map(|st| st != "Z").unwrap_or(false)
        }
        Err(_) => false,
    }
}
fn proc_cmdline_contains(pid: i64, needle: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            String::from_utf8_lossy(&b)
                .replace('\0', " ")
                .contains(needle)
        })
        .unwrap_or(false)
}
fn count_domains(p: &Path) -> i64 {
    // grep -v '^[[:space:]]*#' -e '^[[:space:]]*$' | wc -l
    let Ok(bytes) = std::fs::read(p) else {
        return 0;
    };
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .filter(|l| {
            let t = l.trim_start_matches(|c: char| c.is_ascii_whitespace());
            !t.is_empty() && !t.starts_with('#')
        })
        .count() as i64
}
fn file_bytes(p: &Path) -> i64 {
    std::fs::metadata(p).map(|m| m.len() as i64).unwrap_or(0)
}
fn parse_digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}
fn reload_trigger(data: &Path) {
    let _ = std::fs::write(data.join("run/reload.trigger"), format!("{}\n", now_epoch()));
}
/// 原子写（tmp 带 pid 后缀 + rename，与 shell .tmp.$$ 同义）。
fn write_atomic_pid(path: &Path, body: &[u8]) -> bool {
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    if std::fs::write(&tmp, body).is_err() {
        return false;
    }
    if std::fs::rename(&tmp, path).is_ok() {
        true
    } else {
        // shell 兜底：mv 失败 cat 覆盖（跨文件系统等）。
        let ok = std::fs::write(path, body).is_ok();
        let _ = std::fs::remove_file(&tmp);
        ok
    }
}
fn unique_dir(data: &Path, prefix: &str) -> Option<PathBuf> {
    // r222: 临时目录进 run/, 不占 data 顶层
    let run = data.join("run");
    let _ = std::fs::create_dir_all(&run);
    for i in 0..100u32 {
        let p = run.join(format!(
            "{}.{}.{}.{:04x}{}",
            prefix,
            std::process::id(),
            crate::sys::now_unix_ms(),
            crate::sys::random_u16(),
            i
        ));
        if std::fs::create_dir(&p).is_ok() {
            return Some(p);
        }
    }
    None
}
/// detached 拉起（走自身 --detach：setsid + 关继承 fd + exec），
/// 返回子进程 pid（detach 进程 exec 成目标，pid 即目标 pid）。
fn spawn_detached(ctx: &Ctx, argv: &[String]) -> i64 {
    let exe = self_exe(&ctx.moddir);
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("--detach").arg("--");
    for a in argv {
        cmd.arg(a);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    match cmd.spawn() {
        Ok(child) => child.id() as i64,
        Err(_) => 0,
    }
}

// ---------- sha256（指纹用，无新依赖） ----------

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}
fn sha256_16_file(p: &Path) -> String {
    match std::fs::read(p) {
        Ok(b) => sha256_hex(&b)[..16].to_string(),
        Err(_) => String::new(),
    }
}
/// _sha_body：grep -v '^#' | sha256sum 前 16 位。
fn sha_body_16(p: &Path) -> String {
    let Ok(b) = std::fs::read(p) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&b);
    let mut body = String::new();
    for line in text.split_inclusive('\n') {
        if !line.starts_with('#') {
            body.push_str(line);
        }
    }
    sha256_hex(body.as_bytes())[..16].to_string()
}

// ---------- URL 换算与候选线路 ----------

/// jsDelivr gh 形态拆解：(owner, repo, branch, file)。
fn jsdelivr_parts(url: &str) -> Option<(String, String, String, String)> {
    let rest = url.strip_prefix("https://cdn.jsdelivr.net/gh/")?;
    let (owner, rest) = rest.split_once('/')?;
    if owner.is_empty() {
        return None;
    }
    let (repo, rest) = rest.split_once('@')?;
    if repo.is_empty() || repo.contains('/') {
        return None;
    }
    let (branch, file) = rest.split_once('/')?;
    if branch.is_empty() || file.is_empty() {
        return None;
    }
    Some((owner.into(), repo.into(), branch.into(), file.into()))
}
fn fallback_url(url: &str) -> String {
    match jsdelivr_parts(url) {
        Some((o, r, b, f)) => format!("https://raw.githubusercontent.com/{o}/{r}/{b}/{f}"),
        None => String::new(),
    }
}
fn relay_url(url: &str) -> String {
    match jsdelivr_parts(url) {
        Some((_, _, _, f)) if f == "blacklist.txt" || f == "whitelist.txt" => {
            format!("https://rules.1006.ccwu.cc/rules/{f}")
        }
        _ => String::new(),
    }
}
fn api_url(url: &str) -> String {
    match jsdelivr_parts(url) {
        Some((o, r, b, f)) => {
            format!("https://api.github.com/repos/{o}/{r}/contents/{f}?ref={b}")
        }
        None => String::new(),
    }
}
fn cdn_url(host: &str, url: &str) -> String {
    match url.strip_prefix("https://cdn.jsdelivr.net/gh/") {
        Some(rest) => format!("https://{host}/gh/{rest}"),
        None => String::new(),
    }
}
fn bust_url(url: &str, now_ts: i64) -> String {
    if url.starts_with("https://") {
        if url.contains('?') {
            format!("{url}&v={now_ts}")
        } else {
            format!("{url}?v={now_ts}")
        }
    } else {
        url.to_string()
    }
}
/// 只留三条快稳线路：primary（jsDelivr 官方）、quantil（网宿国内）、
/// relay（自建中转，权威）。cloudflare/fastly/gcore/api/raw 已取消，
/// 设备上旧 rule_sources.txt 残留行也按名/域名一律过滤，不参与
/// 下载、测速与面板手动选择。
fn route_kept(name: &str, url: &str) -> bool {
    if matches!(name, "primary" | "quantil" | "relay") {
        return true;
    }
    // 改名残留也拦：取消线路的域名不进候选。
    ![
        "https://0106.us.ci/",
        "https://fastly.jsdelivr.net/",
        "https://gcore.jsdelivr.net/",
        "https://api.github.com/",
        "https://raw.githubusercontent.com/",
    ]
    .iter()
    .any(|h| url.starts_with(h))
        && matches!(name, "primary" | "quantil" | "relay")
}
fn is_auth_name(name: &str) -> bool {
    name == "relay"
}
/// 可参与权威置顶的源：relay/raw。api 虽是权威内容，但大文件
/// （block 约 3.4MB）经 GitHub API 下载慢、易吃满 20s 超时，
/// 测速（1KB range）快不代表整份快——只留兜底，不置顶。
fn is_pin_auth_name(name: &str) -> bool {
    name == "relay"
}
fn cand_rank(name: &str) -> i64 {
    match name {
        "primary" => 0,
        "quantil" => 1,
        "relay" => 2,
        _ => 8,
    }
}
fn cand_penalty(name: &str, route: &str) -> i64 {
    if route == "proxy" {
        return 0;
    }
    match name {
        "primary" | "quantil" => 0,
        "relay" => 300,
        _ => 500,
    }
}

/// 候选源视图 = module 发的那份 + $DATA 用户改动，按 shell 同口径去重
/// （mirror 行的去重键是 "url name" 整段，主源是 url 本身）。
fn build_view(ctx: &Ctx) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut keys: HashSet<String> = HashSet::new();
    for f in [ctx.moddir.join("data/lists/rule_sources.txt"), ctx.sources()] {
        let Some(text) = read_lossy(&f) else { continue };
        for raw in text.lines() {
            let line = raw.replace('\r', "");
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key = if let Some(rest) = line.strip_prefix("mirror ") {
                match rest.split_once(' ') {
                    Some((_, u)) => u.to_string(),
                    None => continue,
                }
            } else if line.starts_with("block ") || line.starts_with("allow ") {
                match line.split_once(' ') {
                    Some((_, u)) => u.to_string(),
                    None => continue,
                }
            } else {
                continue;
            };
            if !key.starts_with("https://") {
                continue;
            }
            if keys.insert(key) {
                out.push(line);
            }
        }
    }
    out
}
fn orig_url(view: &[String], kind: &str) -> String {
    let prefix = format!("{kind} ");
    for line in view {
        if let Some(u) = line.strip_prefix(&prefix) {
            return u.split_whitespace().next().unwrap_or("").to_string();
        }
    }
    String::new()
}

#[derive(Clone, Debug)]
struct Cand {
    name: String,
    url: String,
}
fn build_candidates(view: &[String], kind: &str, orig: &str) -> Vec<Cand> {
    let mut out: Vec<Cand> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |name: &str, url: &str, out: &mut Vec<Cand>| {
        if route_kept(name, url) && seen.insert(url.to_string()) {
            out.push(Cand {
                name: name.to_string(),
                url: url.to_string(),
            });
        }
    };
    for line in view {
        let line = line.replace('\r', "");
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix(&format!("mirror {kind} ")) {
            let mut it = rest.splitn(2, ' ');
            let url = it.next().unwrap_or("");
            let mut name = it.next().unwrap_or("mirror");
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                name = "mirror";
            }
            push(name, url, &mut out);
        } else if let Some(url) = line.strip_prefix(&format!("{kind} ")) {
            push("primary", url, &mut out);
        }
    }
    if !orig.is_empty() {
        for (name, url) in [
            ("quantil", cdn_url("quantil.jsdelivr.net", orig)),
            ("relay", relay_url(orig)),
        ] {
            if !url.is_empty() {
                push(name, &url, &mut out);
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
struct Ordered {
    name: String,
    url: String,
    ms: i64,
}
/// 测速排序纯函数：score=ms+惩罚（手动源置顶 -1000000，失败
/// 999999+rank*1000+惩罚，上次成功粘性 -600），按 (score,rank) 排；
/// relay/raw 权威源与最快差距 ≤1000 时置顶（手动选源不重排）；
/// api 不参与置顶，且排到存活 relay/raw 之后作兜底（relay/raw
/// 测速全灭时 api 仍按 score 靠前，不被死源挡住）。
fn order_by_ms(
    cands: &[Cand],
    ms_map: &HashMap<String, i64>,
    route: &str,
    pref: &str,
    last_ok: &str,
) -> Vec<Ordered> {
    let mut scored: Vec<(i64, i64, Ordered)> = cands
        .iter()
        .map(|c| {
            let ms = ms_map.get(&c.name).copied().unwrap_or(999999);
            let rank = cand_rank(&c.name);
            let score = if !pref.is_empty() && (pref == c.name || pref == c.url) {
                -1000000
            } else if ms >= 999999 {
                999999 + rank * 1000 + cand_penalty(&c.name, route)
            } else {
                let mut s = ms + cand_penalty(&c.name, route);
                if !last_ok.is_empty() && c.name == last_ok {
                    s -= 600;
                }
                s
            };
            (
                score,
                rank,
                Ordered {
                    name: c.name.clone(),
                    url: c.url.clone(),
                    ms,
                },
            )
        })
        .collect();
    scored.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut out: Vec<Ordered> = scored.into_iter().map(|(_, _, o)| o).collect();
    if pref.is_empty() {
        // api 兜底：移到最后一个存活 relay/raw 之后，避免镜像成功后
        // 权威核对先试 api 整份大文件、relay 反而排后面。
        if let Some(last_pin) = out
            .iter()
            .rposition(|o| is_pin_auth_name(&o.name) && o.ms < 999999)
        {
            let mut apis: Vec<Ordered> = Vec::new();
            let mut i = 0;
            while i < out.len() && i <= last_pin {
                if out[i].name == "api" {
                    apis.push(out.remove(i));
                } else {
                    i += 1;
                }
            }
            // 删掉 last_pin 之前的 api 后，last_pin 元素前移 apis.len() 位，
            // 插到其后一位即 last_pin - apis.len() + 1。
            let insert_at = last_pin + 1 - apis.len();
            for (j, a) in apis.into_iter().enumerate() {
                out.insert(insert_at + j, a);
            }
        }
    }
    if pref.is_empty() && out.len() >= 2 {
        if let Some(auth) = out.iter().position(|o| is_pin_auth_name(&o.name)) {
            if auth > 0
                && ((out[auth].ms < 999999
                    && out[0].ms < 999999
                    && out[auth].ms <= out[0].ms + 1000)
                    || out[0].ms >= 999999)
            {
                let a = out.remove(auth);
                out.insert(0, a);
            }
        }
    }
    out
}

/// 取消测速/手动选择：三线路固定顺序 primary -> quantil -> relay，
/// 失败逐条换下一条，不再探针测速、不读测速缓存。
fn fixed_order(cands: &[Cand]) -> Vec<Ordered> {
    let mut out: Vec<Ordered> = cands
        .iter()
        .map(|c| Ordered { name: c.name.clone(), url: c.url.clone(), ms: 0 })
        .collect();
    out.sort_by_key(|o| cand_rank(&o.name));
    out
}

// ---------- 下载器（自研全 Rust：crate::fetch 进程内 fetch/probe） ----------

struct Fetcher {
    ctx: Arc<Ctx>,
}
impl Fetcher {
    fn new(ctx: Arc<Ctx>) -> Fetcher {
        Fetcher { ctx }
    }
    fn note(&self) -> String {
        "builtin-fetch".to_string()
    }
    /// 自研 probe：返回 (ms, code, kind)，ms=-1 失败；kind 为失败
    /// 分类（成功为空），proxy_ready 靠它判代理连不上。
    fn probe_one(&self, route: &str, url: &str) -> (i64, String, String) {
        let hdr = if url.starts_with("https://api.github.com/") {
            "Accept: application/vnd.github.raw"
        } else {
            ""
        };
        let proxy = if route == "proxy" {
            Some("http://127.0.0.1:7890")
        } else {
            None
        };
        match crate::fetch::probe_https(url, proxy, hdr, 6) {
            Ok((resp, ms)) => {
                let code = format!("{:03}", resp.status);
                if (code.starts_with('2') || code.starts_with('3')) && ms < 999999 {
                    (ms, code, String::new())
                } else {
                    (-1, code, "http".to_string())
                }
            }
            Err(e) => {
                // probe 失败原因落 daemon.log（r116 口径）。
                daemon_log(&self.ctx.data, &format!("probe error: {url} {}", e.message));
                let (kind, _) = classify_fetch_error(route, &e.message, 6);
                (-1, "000".to_string(), kind)
            }
        }
    }
    fn proxy_ready(&self) -> bool {
        for u in [
            "https://cdn.jsdelivr.net/",
            "https://quantil.jsdelivr.net/",
            "https://rules.1006.ccwu.cc/",
        ] {
            let (_, code, kind) = self.probe_one("proxy", u);
            if !code.is_empty() && code != "000" {
                return true;
            }
            // 连不上本机代理本身（旧 curl rc=7 语义）：立刻判未就绪，
            // 不再逐个域名空等；代理通但上游失败则换下一个域名试。
            if kind == "proxy" {
                return false;
            }
        }
        false
    }
}

/// 自研 fetch 错误文案 -> (kind, detail)，kind 语义与 shell/curl
/// 时代一致：dns/network/timeout/tls/too_big/blocked/http/proxy/
/// config（truncated 沿用旧有）。判定顺序：先 cap/代理/DNS，再
/// TLS/超时/截断，避免 DNS 错误串里内嵌的 timeout/unreachable
/// 把分类带偏。
fn classify_fetch_error(route: &str, err: &str, max_s: i64) -> (String, String) {
    let e = err.to_ascii_lowercase();
    let brief: String = err.chars().take(200).collect();
    let has = |keys: &[&str]| keys.iter().any(|k| e.contains(k));
    if has(&["exceeds", "byte cap"]) {
        return ("too_big".into(), "文件超过 8MB 上限，已拒绝".into());
    }
    if route == "proxy"
        && has(&[
            "proxy connect",
            "socks5",
            "parse proxy",
            "proxy host",
            "proxy scheme",
            "https proxy",
            "bad proxy",
            // 连本机代理端口本身被拒/连不上（旧 curl rc=7 语义）
            "dial tcp 127.0.0.1:7890",
        ])
    {
        return (
            "proxy".into(),
            format!("连不上本机代理 127.0.0.1:7890 或代理拒绝转发（{brief}）"),
        );
    }
    if has(&["dns", "definitive empty"]) {
        return (
            "dns".into(),
            "DNS 解析失败（下载域名解析不到，可能是网络 DNS 不通或被拦截）".into(),
        );
    }
    if has(&[
        "certificate",
        "handshake",
        "fatal alert",
        "corrupt message",
        "peer misbehaved",
        "tls",
        "ssl",
        "protocol version",
        "cipher",
    ]) {
        return ("tls".into(), format!("TLS 握手/证书失败（{brief}）"));
    }
    if has(&["timeout", "timed out", "would block"]) {
        return (
            "timeout".into(),
            format!("下载超时（max {max_s}s，弱网或线路不通）"),
        );
    }
    if has(&["too many redirects", "redirect downgrade"]) {
        return ("http".into(), format!("重定向异常（{brief}）"));
    }
    if has(&[
        "unexpected eof",
        "eof",
        "decompress failed",
        "unsupported content-encoding",
        "bad status line",
        "response headers too large",
    ]) {
        return (
            "truncated".into(),
            format!("下载中途断开或内容损坏，文件不完整（{brief}）"),
        );
    }
    if has(&["bad url", "bad server name", "bad host"]) {
        return ("config".into(), format!("下载地址不合法（{brief}）"));
    }
    (
        "network".into(),
        format!("连接被拒绝/连不上服务器（{brief}）"),
    )
}

#[derive(Default, Clone)]
struct FetchRes {
    ok: bool,
    kind: String,
    detail: String,
    http: String,
    remote: String,
    src_time: String,
    etag: String,
    /// 自研 fetch 传输错误原文（http=000 时分类用），成功为空。
    err: String,
}

impl Fetcher {
    /// fetch_url：8MB 上限、https-only、超时按 kind/测速/整轮剩余预算
    /// 钳制（留 20s 收尾），失败分类与 shell 一致。下载走进程内
    /// 自研 fetch（direct 带 egress mark、proxy 走 127.0.0.1:7890），
    /// 正文内存中解压后落盘，etag/src_time 直接取响应头。
    fn fetch_url(
        &self,
        route: &str,
        url: &str,
        out: &Path,
        kind: &str,
        probe_ms: i64,
        end: &AtomicI64,
    ) -> FetchRes {
        self.fetch_url_capped(route, url, out, kind, probe_ms, end, 0)
    }
    /// cap_s>0 时整份下载再钳一个上限（meta 小文件核对用，
    /// 不让核对本身吃掉权威整份下载的预算）。
    fn fetch_url_capped(
        &self,
        route: &str,
        url: &str,
        out: &Path,
        kind: &str,
        probe_ms: i64,
        end: &AtomicI64,
        cap_s: i64,
    ) -> FetchRes {
        let mut r = FetchRes {
            http: "000".into(),
            ..Default::default()
        };
        if url.is_empty() {
            r.kind = "config".into();
            r.detail = "空地址".into();
            return r;
        }
        if url.starts_with('-') {
            r.kind = "config".into();
            r.detail = "坏地址".into();
            return r;
        }
        if !url.starts_with("https://") {
            r.kind = "config".into();
            r.detail = "只允许 https".into();
            return r;
        }
        let mut max_s = if kind == "allow" { 15i64 } else { 20 };
        if route == "proxy" && max_s > 15 {
            max_s = 15;
        }
        if probe_ms >= 999999 {
            max_s = if kind == "allow" { 10 } else { 12 };
        }
        let left = end.load(Ordering::SeqCst) - now_epoch();
        let cap = left - 20;
        if cap < 10 {
            r.kind = "timeout".into();
            r.detail = format!("整轮预算只剩 {left} 秒");
            return r;
        }
        if max_s > cap {
            max_s = cap;
        }
        if cap_s > 0 && max_s > cap_s {
            max_s = cap_s;
        }
        let _ = std::fs::remove_file(out);
        let hdr = if url.starts_with("https://api.github.com/") {
            "Accept: application/vnd.github.raw"
        } else {
            ""
        };
        let proxy = if route == "proxy" {
            Some("http://127.0.0.1:7890")
        } else {
            None
        };
        match crate::fetch::fetch_https(url, proxy, hdr, max_s, 8 << 20) {
            Ok(resp) => {
                r.http = format!("{:03}", resp.status);
                r.remote = resp.remote_ip.clone();
                // 源版本时间/ETag 直接取响应头（最后一跳）。
                let lm = resp.header("last-modified").unwrap_or("");
                let dt = resp.header("date").unwrap_or("");
                r.src_time = if !lm.is_empty() { lm } else { dt }.to_string();
                r.etag = resp
                    .header("etag")
                    .unwrap_or("")
                    .trim()
                    .replace('"', "");
                if let Err(e) = crate::util::write_file_atomic(out, &resp.body) {
                    r.kind = "truncated".into();
                    r.detail = format!("下载文件写盘失败（{}）", crate::sys::err_str(&e));
                    return r;
                }
            }
            Err(e) => {
                daemon_log(
                    &self.ctx.data,
                    &format!("cloud update: builtin fetch failed {url}: {}", e.message),
                );
                r.remote = e.remote_ip;
                r.err = e.message;
            }
        }
        // 占位地址证据判定（已拿到 2xx 不拦，fake-ip+TUN 内容仍真）。
        if !r.http.starts_with('2') && route == "direct" {
            if r.remote.starts_with("198.18.") || r.remote.starts_with("198.19.") {
                r.kind = "blocked".into();
                r.detail = format!(
                    "下载域名解析到占位地址 {}（198.18 段），直连被 DNS/代理模式映射拦住",
                    r.remote
                );
                return r;
            }
            if r.remote == "0.0.0.0" || r.remote == "127.0.0.1" {
                r.kind = "blocked".into();
                r.detail = format!("下载域名解析到 {}，像是被自家拦截/私人 DNS 拦住", r.remote);
                return r;
            }
        }
        if !r.err.is_empty() {
            let (k, d) = classify_fetch_error(route, &r.err, max_s);
            r.kind = k;
            r.detail = d;
            return r;
        }
        match r.http.as_str() {
            h if h.starts_with('2') => {}
            "403" | "451" => {
                r.kind = "blocked".into();
                r.detail = format!("服务器返回 HTTP {}（被拦/拒绝访问）", r.http);
                return r;
            }
            "404" | "410" => {
                r.kind = "http".into();
                r.detail = format!("服务器返回 HTTP {}（源地址不存在）", r.http);
                return r;
            }
            h if h.starts_with('5') => {
                if route == "proxy" {
                    r.kind = "proxy".into();
                    r.detail = format!("代理返回 HTTP {}（代理上游不通）", r.http);
                } else {
                    r.kind = "http".into();
                    r.detail = format!("服务器返回 HTTP {}", r.http);
                }
                return r;
            }
            _ => {
                r.kind = "http".into();
                r.detail = format!("服务器返回 HTTP {}", r.http);
                return r;
            }
        }
        let sz = file_bytes(out);
        if !out.exists() {
            r.kind = "truncated".into();
            r.detail = "下载文件读不到大小".into();
            return r;
        }
        if sz <= 0 {
            r.kind = "truncated".into();
            r.detail = "下载到空文件".into();
            return r;
        }
        if sz > 8388608 {
            r.kind = "too_big".into();
            r.detail = format!("文件 {sz} 字节超过 8MB 上限，已拒绝");
            return r;
        }
        r.ok = true;
        r
    }
}

// ---------- cloud_status stale 回收与看门狗 ----------

/// nora_cloud_recover_stale：running 的 pid 已死/被复用/超 900s 时
/// 回收为 fail（保留 last_success 与计数）；force_own 只回收自己写的。
fn recover_stale(ctx: &Ctx, force_own: bool) {
    let file = ctx.cloud_status();
    let Some(text) = read_lossy(&file) else {
        return;
    };
    let kv = parse_kv_first(&file);
    if kv_get(&kv, "status") != "running" {
        return;
    }
    let pid: i64 = kv_get(&kv, "running_pid").parse().unwrap_or(0);
    let ts: i64 = kv_get(&kv, "running_ts").parse().unwrap_or(0);
    let since = kv_get(&kv, "running_since");
    let now = now_epoch();
    let age = if ts > 0 && now > 0 { now - ts } else { 0 };
    if force_own {
        if pid != std::process::id() as i64 {
            return;
        }
    } else if pid > 0 && pid_alive(pid) {
        if proc_cmdline_contains(pid, "adblock") && age < 900 {
            return;
        }
    }
    let err = format!(
        "上次更新中断（进程已退出，开始于 {}），旧名单保留，重新更新即可",
        if since.is_empty() { "未知" } else { &since }
    );
    let mut out = String::new();
    for line in text.lines() {
        let key = line.split('=').next().unwrap_or("");
        if matches!(
            key,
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
    write_atomic_pid(&file, out.as_bytes());
    // 清 cloud_status.txt.tmp.* 残留
    if let Ok(rd) = std::fs::read_dir(&ctx.data) {
        for e in rd.flatten() {
            if e.file_name()
                .to_string_lossy()
                .starts_with("cloud_status.txt.tmp.")
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let phase = parse_kv_first(&ctx.data.join("run/cloud_progress.txt"));
    if kv_get(&phase, "phase") != "done" {
        let _ = std::fs::write(
            ctx.data.join("run/cloud_progress.txt"),
            format!("phase=fail\npct=0\ngot=0\ntotal=0\nerror={err}\n"),
        );
    }
    daemon_log(
        &ctx.data,
        &format!("cloud update: recovered stale running (pid={pid} age={age}s) -> fail"),
    );
}

fn kill_pid(pid: i64, sig: i32) {
    if pid > 0 {
        unsafe { crate::sys::kill(pid as i32, sig) };
    }
}
/// 进程树（/proc ppid 链 BFS，排除自己）：后代 pid 列表。
fn descendant_pids(main: i64, self_pid: i64) -> Vec<i64> {
    let mut ppid_of: HashMap<i64, i64> = HashMap::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<i64>() else {
                continue;
            };
            if let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) {
                if let Some(i) = stat.rfind(')') {
                    let ppid: i64 = stat[i + 2..]
                        .split_whitespace()
                        .nth(1)
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    ppid_of.insert(pid, ppid);
                }
            }
        }
    }
    let mut all: Vec<i64> = Vec::new();
    let mut frontier = vec![main];
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for (pid, ppid) in &ppid_of {
            if *pid == self_pid || all.contains(pid) {
                continue;
            }
            if frontier.contains(ppid) {
                all.push(*pid);
                next.push(*pid);
            }
        }
        frontier = next;
    }
    all
}

/// cloud-watchdog <main pid> <end epoch> <max s>：到点杀更新进程树，
/// 先落 progress/status=fail（保留 last_success），TERM 后 2s 补 KILL。
pub fn cloud_watchdog_cmd(args: &[String]) -> i32 {
    let main_pid: i64 = args.get(0).and_then(|s| s.parse().ok()).unwrap_or(0);
    let end: i64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let max_s: i64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    if main_pid <= 0 || end <= 0 {
        return 0;
    }
    let ctx = Ctx::new();
    while pid_alive(main_pid) {
        if now_epoch() >= end {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !pid_alive(main_pid) {
        return 0;
    }
    let killing = ctx.data.join(format!("run/.upd_wd_killing.{main_pid}"));
    let _ = std::fs::write(&killing, "");
    daemon_log(
        &ctx.data,
        &format!(
            "cloud update: watchdog timeout after {max_s}s, killing update process tree (main={main_pid}), lists kept"
        ),
    );
    let _ = std::fs::write(
        ctx.data.join("run/cloud_progress.txt"),
        format!("phase=fail\npct=0\ngot=0\ntotal=0\nerror=更新超时（{max_s} 秒），已保留旧名单\n"),
    );
    let kv = parse_kv_first(&ctx.cloud_status());
    let body = format!(
        "result=fail\nlast_update={}\nlast_success={}\nlast_success_ts={}\nstatus=fail\nerror=更新超时（{max_s} 秒，看门狗终止），已保留旧名单\nerror_kind=timeout\nerror_hint=网络太慢或线路不通时换个网络重试\nsources_total=0\nsources_ok=0\nsources_fail=0\nrules_signature=unsigned\n",
        nora_now(),
        kv_get(&kv, "last_success"),
        kv_get(&kv, "last_success_ts")
    );
    let tmp = PathBuf::from(format!("{}.tmp.wd", ctx.cloud_status().display()));
    if std::fs::write(&tmp, &body).is_ok() {
        let _ = std::fs::rename(&tmp, ctx.cloud_status());
    }
    let self_pid = std::process::id() as i64;
    for p in descendant_pids(main_pid, self_pid) {
        kill_pid(p, crate::sys::SIGTERM);
    }
    kill_pid(main_pid, crate::sys::SIGTERM);
    std::thread::sleep(Duration::from_secs(2));
    if pid_alive(main_pid) {
        for p in descendant_pids(main_pid, self_pid) {
            kill_pid(p, crate::sys::SIGKILL);
        }
        kill_pid(main_pid, crate::sys::SIGKILL);
    }
    let _ = std::fs::remove_file(&killing);
    0
}

// ---------- sources-progress ----------

/// 聚合 per-kind 进度纯函数（shell sources-progress 同口径）。
fn progress_aggregate(
    block: Option<&HashMap<String, String>>,
    allow: Option<&HashMap<String, String>>,
    main: Option<&str>,
) -> String {
    let (mut got, mut tot, mut spd) = (0i64, 0i64, 0i64);
    let (mut src, mut route, mut any) = (String::new(), String::new(), false);
    for (kind, kv) in [("block", block), ("allow", allow)] {
        let Some(kv) = kv else { continue };
        any = true;
        // shell 逐行读、重复键后行覆盖累加口径是「每行都加」；文件由
        // 监控单写、键不重复，这里按末值累加等价。
        if let Some(v) = kv.get("got").and_then(|s| parse_digits(s)) {
            got += v;
        }
        if let Some(v) = kv.get("total").and_then(|s| parse_digits(s)) {
            tot += v;
        }
        if let Some(v) = kv.get("speed_bps").and_then(|s| parse_digits(s)) {
            spd += v;
        }
        if kind == "block" {
            if let Some(v) = kv.get("source") {
                src = v.clone();
            }
        }
        if let Some(v) = kv.get("route") {
            route = v.clone();
        }
    }
    let phase = if any {
        main.and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("phase="))
                .map(|s| s.trim_end_matches('\r').to_string())
        })
        .unwrap_or_default()
    } else {
        String::new()
    };
    match phase.as_str() {
        "done" | "fail" => main.unwrap_or("").to_string(),
        _ => {
            if any {
                let mut pct = if tot > 0 { got * 100 / tot } else { 0 };
                if pct > 99 {
                    pct = 99;
                }
                format!(
                    "phase=download\ngot={got}\ntotal={tot}\npct={pct}\nspeed_bps={spd}\nsource={src}\nroute={route}\n"
                )
            } else if let Some(t) = main {
                t.to_string()
            } else {
                "phase=idle\npct=0\ngot=0\ntotal=0\nspeed_bps=0\n".to_string()
            }
        }
    }
}

pub fn sources_progress_cmd() -> i32 {
    let ctx = Ctx::new();
    let block_p = ctx.data.join("run/cloud_progress_block.txt");
    let allow_p = ctx.data.join("run/cloud_progress_allow.txt");
    let block = block_p.exists().then(|| parse_kv_last(&block_p));
    let allow = allow_p.exists().then(|| parse_kv_last(&allow_p));
    let main = read_lossy(&ctx.data.join("run/cloud_progress.txt"));
    print!(
        "{}",
        progress_aggregate(block.as_ref(), allow.as_ref(), main.as_deref())
    );
    0
}
/// key=value 末行优先（进度文件读法）。
fn parse_kv_last(path: &Path) -> HashMap<String, String> {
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

// ---------- r160 重写：误删段重建（Shared/增量/全量/DoH/状态/自定义源） ----------
// 说明：原 probe 与 update_rules_cmd 之间约 2300 行在改 probe_sources_cmd
// 时被误删且无备份。本段按残体引用与 cloud_status 兼容键重写，行为口径：
// 三线路固定顺序全量、relay meta/diff 增量、失败回退全量、护栏/落盘仍走
// 残体原逻辑。测速/手动选择已取消，不再写 src_probe_*。

fn head_bytes(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}
fn read_lines(p: &Path) -> Vec<String> {
    read_lossy_or_empty(p)
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.trim().is_empty())
        .collect()
}
fn write_lines(p: &Path, lines: &[String]) -> bool {
    let mut body = String::new();
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    std::fs::write(p, body).is_ok()
}
fn valid_pref(p: &str) -> bool {
    if p.is_empty() {
        return true;
    }
    if p.starts_with("https://") {
        return p.len() > 8
            && !p.chars().any(|c| {
                c.is_whitespace() || matches!(c, ';' | '\'' | '"' | '`' | '$' | '\\' | '<' | '>')
            });
    }
    p.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
/// 下载域名进 safety 白名单（只三线路域名 + 自定义源主机），防自家拦截
/// 把订阅下载拦掉。已有则不动文件。
fn ensure_download_whitelist(ctx: &Ctx, _view: &[String]) {
    let mut hosts: Vec<String> = vec![
        "cdn.jsdelivr.net".into(),
        "quantil.jsdelivr.net".into(),
        "rules.1006.ccwu.cc".into(),
    ];
    for (_, url) in read_custom_sources(&ctx.data) {
        if let Some(h) = url_host(&url) {
            if !hosts.contains(&h) {
                hosts.push(h);
            }
        }
    }
    for path in [
        ctx.listdir.join("safety_whitelist.txt"),
        ctx.data.join("lists/safety_whitelist.txt"),
    ] {
        let cur = read_lossy_or_empty(&path);
        let have: HashSet<String> = cur
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .collect();
        let missing: Vec<&String> = hosts.iter().filter(|h| !have.contains(*h)).collect();
        if missing.is_empty() {
            continue;
        }
        let mut body = cur;
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        for h in missing {
            body.push_str(h);
            body.push('\n');
        }
        write_atomic_pid(&path, body.as_bytes());
        if ctx.listdir.join("safety_whitelist.txt")
            == ctx.data.join("lists/safety_whitelist.txt")
        {
            break;
        }
    }
}
fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = hostport.split(':').next()?.to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

// ----- 通配过滤 / glob -----
fn glob_match(pat: &str, s: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = s.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
/// 过宽通配丢弃：无效通配、或 glob 能命中 protected/shared 裸域
/// （*snssdk*、!*gifshow.com*、*.com、pinduoduo.*）一律丢；
/// ads*.example.com、*-reading-ad.qznovelvod.com 这类具体通配保留。
/// parsecmd 已先丢 wildcard_equivalent_protected，这里是合并层二道护栏
/// （自定义源通配也走这里）。
fn filter_wild(lines: &[String]) -> (Vec<String>, i64) {
    use nora_adblock_engine::domain::{PROTECTED_BARE_DOMAINS, SHARED_SUFFIX_DENYLIST};
    let mut kept = Vec::new();
    let mut dropped = 0i64;
    for raw in lines {
        let l = raw.trim();
        let pat = l.strip_prefix('!').unwrap_or(l);
        let ok = nora_adblock_engine::wildcard::valid_wildcard_pattern(pat)
            && !PROTECTED_BARE_DOMAINS
                .iter()
                .chain(SHARED_SUFFIX_DENYLIST.iter())
                .any(|dom| glob_match(pat, dom) || glob_match(pat, &format!("x.{dom}")));
        if ok {
            if !kept.contains(&l.to_string()) {
                kept.push(l.to_string());
            }
        } else {
            dropped += 1;
        }
    }
    (kept, dropped)
}

// ----- DoH 表清洗 -----
fn doh_clean(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let d = line.trim().trim_end_matches('\r').to_ascii_lowercase();
        if d.is_empty() || d.starts_with('#') {
            continue;
        }
        if crate::parsecmd::valid_plain_domain_awk(&d) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}
fn doh_nets_clean(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let l = line.trim().trim_end_matches('\r');
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.split_whitespace();
        let (Some(fam), Some(cidr), None) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        let Some((ip, prefix)) = cidr.split_once('/') else {
            continue;
        };
        let ok = match fam {
            "4" if prefix == "32" => ip
                .parse::<std::net::Ipv4Addr>()
                .map(|a| {
                    !(a.is_private()
                        || a.is_loopback()
                        || a.is_link_local()
                        || a.is_multicast()
                        || a.is_unspecified()
                        || a.octets()[0] == 0
                        || (a.octets()[0] == 198 && (a.octets()[1] == 18 || a.octets()[1] == 19))
                        || (a.octets()[0] == 100 && (64..128).contains(&a.octets()[1])))
                })
                .unwrap_or(false),
            "6" if prefix == "128" => ip
                .parse::<std::net::Ipv6Addr>()
                .map(|a| {
                    !(a.is_loopback()
                        || a.is_unspecified()
                        || a.is_multicast()
                        || (a.segments()[0] & 0xffc0) == 0xfe80
                        || (a.segments()[0] & 0xfe00) == 0xfc00)
                })
                .unwrap_or(false),
            _ => false,
        };
        if ok {
            let norm = format!("{fam} {cidr}");
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

// ----- diff -----
fn merge_diff(cache: &[String], plus: &[String], minus: &[String]) -> Vec<String> {
    let minus_set: HashSet<&String> = minus.iter().collect();
    let mut set: HashSet<String> = cache
        .iter()
        .filter(|l| !minus_set.contains(l))
        .cloned()
        .collect();
    for p in plus {
        set.insert(p.clone());
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}
fn diff_section(text: &str, kind: &str) -> (Vec<String>, Vec<String>) {
    let (mut plus, mut minus) = (Vec::new(), Vec::new());
    let mut cur = "";
    for line in text.lines() {
        let l = line.trim_end_matches('\r');
        if l == "[block]" {
            cur = "block";
            continue;
        }
        if l == "[allow]" {
            cur = "allow";
            continue;
        }
        if cur != kind {
            continue;
        }
        if let Some(r) = l.strip_prefix('+') {
            if !r.trim().is_empty() {
                plus.push(r.trim().to_string());
            }
        } else if let Some(r) = l.strip_prefix('-') {
            if !r.trim().is_empty() {
                minus.push(r.trim().to_string());
            }
        }
    }
    (plus, minus)
}

fn fail_human(kind: &str, fail_kind: &str, detail: &str, attempts: i64, routes: &str) -> String {
    let name = if kind == "allow" { "放行名单" } else { "拦截名单" };
    let via = if routes.split_whitespace().any(|r| r == "proxy") {
        "（直连+代理都试过）"
    } else {
        ""
    };
    match fail_kind {
        "guard" => format!(
            "{name}新名单条数异常，已拦截落盘：{detail}。旧名单保留；确认云端确实减量时用 update-rules --force 放行一次"
        ),
        "timeout" => format!(
            "{name}下载超时{via}（试了 {attempts} 条线路）：{detail}。旧名单保留，换个网络或稍后再更新"
        ),
        _ => format!(
            "{name}下载失败{via}（试了 {attempts} 条线路）：{detail}。旧名单保留，稍后再更新"
        ),
    }
}

// ----- meta / 指纹 -----
#[derive(Default, Clone)]
struct MetaSha {
    commit: String,
    block_sha: String,
    allow_sha: String,
    allow_raw_sha: String,
}
fn meta_sha_matches(kind: &str, sha: &str, meta: &MetaSha) -> bool {
    if sha.is_empty() {
        return false;
    }
    match kind {
        "block" => !meta.block_sha.is_empty() && sha == meta.block_sha,
        "allow" => {
            (!meta.allow_sha.is_empty() && sha == meta.allow_sha)
                || (!meta.allow_raw_sha.is_empty() && sha == meta.allow_raw_sha)
        }
        _ => false,
    }
}
#[derive(Default, Clone)]
struct Fingerprint {
    vc: String,
    block_sha: String,
    block_n: i64,
    block_nw: i64,
    allow_sha: String,
    allow_n: i64,
    allow_nw: i64,
    disk_stamp: String,
    disk_block: i64,
    disk_allow: i64,
    doh_sync: String,
    doh_n: i64,
    doh_nets_sync: String,
    doh_nets_n: i64,
    base_commit: String,
    // r160: 云端本体计数（不含自定义源），护栏基准用它，
    // 删大自定义源不触发骤降护栏；custom_total 供未变早退判定。
    cloud_block_n: i64,
    cloud_allow_n: i64,
    cloud_block_wild: i64,
    cloud_allow_wild: i64,
    custom_total: i64,
}
fn load_fingerprint(data: &Path) -> Fingerprint {
    let kv = parse_kv_first(&data.join("run/.cloud_fp"));
    let num = |k: &str| kv_get(&kv, k).parse::<i64>().unwrap_or(0);
    Fingerprint {
        vc: kv_get(&kv, "version_code"),
        block_sha: kv_get(&kv, "block_sha"),
        block_n: num("block_n"),
        block_nw: num("block_nw"),
        allow_sha: kv_get(&kv, "allow_sha"),
        allow_n: num("allow_n"),
        allow_nw: num("allow_nw"),
        disk_stamp: kv_get(&kv, "disk_stamp"),
        disk_block: num("disk_block"),
        disk_allow: num("disk_allow"),
        doh_sync: kv_get(&kv, "doh_sync"),
        doh_n: num("doh_n"),
        doh_nets_sync: kv_get(&kv, "doh_nets_sync"),
        doh_nets_n: num("doh_nets_n"),
        base_commit: kv_get(&kv, "base_commit"),
        cloud_block_n: num("cloud_block_n"),
        cloud_allow_n: num("cloud_allow_n"),
        cloud_block_wild: num("cloud_block_wild"),
        cloud_allow_wild: num("cloud_allow_wild"),
        custom_total: num("custom_total"),
    }
}
fn disk_stamp(ctx: &Ctx) -> String {
    let mut acc = String::new();
    for f in [
        "blocklist.txt",
        "whitelist.txt",
        "block_wildcard.txt",
        "allow_wildcard.txt",
    ] {
        acc.push_str(&sha_body_16(&ctx.listdir.join(f)));
        acc.push(':');
    }
    sha256_hex(acc.as_bytes())[..16].to_string()
}

// ----- 自定义规则源 -----
fn valid_custom_url(url: &str) -> bool {
    if !url.starts_with("https://") || url.len() > 2048 || url.len() < 12 {
        return false;
    }
    if url.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '`' | '<' | '>' | '\\')
    }) {
        return false;
    }
    let rest = &url["https://".len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    match url_host(url) {
        Some(h) => h.contains('.') && crate::parsecmd::valid_plain_domain_awk(&h),
        None => false,
    }
}
fn read_custom_sources(data: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in read_lossy_or_empty(&data.join("lists/custom_sources.txt")).lines() {
        let l = line.trim().trim_end_matches('\r');
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.splitn(2, char::is_whitespace);
        let (Some(kind), Some(url)) = (it.next(), it.next()) else {
            continue;
        };
        let url = url.trim().to_string();
        if matches!(kind, "block" | "allow")
            && valid_custom_url(&url)
            && !out.contains(&(kind.to_string(), url.clone()))
        {
            out.push((kind.to_string(), url));
        }
        if out.len() >= 20 {
            break;
        }
    }
    out
}
fn write_custom_sources(data: &Path, list: &[(String, String)]) -> bool {
    let mut body = String::from(
        "# 自定义规则源（面板增删，勿手动改格式）\n# 每行：block|allow <https 订阅链接>，任意 https 规则源均可\n",
    );
    for (k, u) in list {
        body.push_str(&format!("{k} {u}\n"));
    }
    write_atomic_pid(&data.join("lists/custom_sources.txt"), body.as_bytes())
}
fn b64_decode(s: &str) -> Option<String> {
    let mut vals: Vec<u8> = Vec::new();
    for c in s.trim().chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out: Vec<u8> = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = chunk.iter().fold(0u32, |a, v| (a << 6) | *v as u32)
            << (6 * (4 - chunk.len()));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    String::from_utf8(out).ok()
}
fn custom_cache_base(data: &Path, kind: &str, url: &str) -> PathBuf {
    let h = sha256_hex(format!("{kind} {url}").as_bytes());
    data.join(format!("run/.custom_cache_{}", &h[..16]))
}
pub fn custom_sources_cmd(mode: &str, args: &[String]) -> i32 {
    let ctx = Ctx::new();
    let _ = std::fs::create_dir_all(&ctx.data);
    let mut list = read_custom_sources(&ctx.data);
    match mode {
        "custom-sources-list" => {
            for (k, u) in &list {
                println!("{k}\t{u}");
            }
            0
        }
        "custom-sources-add" => {
            let (Some(kind), Some(b64)) = (args.get(0), args.get(1)) else {
                println!("error: usage custom-sources-add <block|allow> <b64url>");
                return 1;
            };
            if !matches!(kind.as_str(), "block" | "allow") {
                println!("error: kind must be block or allow");
                return 1;
            }
            let Some(url) = b64_decode(b64) else {
                println!("error: bad base64 url");
                return 1;
            };
            let url = url.trim().to_string();
            if !valid_custom_url(&url) {
                println!("error: 只允许 https 订阅链接（长度≤2048）");
                return 1;
            }
            if list.contains(&(kind.clone(), url.clone())) {
                println!("ok exists=1 total={}", list.len());
                return 0;
            }
            if list.len() >= 20 {
                println!("error: 自定义规则源最多 20 条");
                return 1;
            }
            list.push((kind.clone(), url));
            if write_custom_sources(&ctx.data, &list) {
                println!("ok total={}", list.len());
                0
            } else {
                println!("error: write custom_sources.txt failed");
                1
            }
        }
        "custom-sources-del" => {
            let Some(b64) = args.get(0) else {
                println!("error: usage custom-sources-del <b64url>");
                return 1;
            };
            let Some(url) = b64_decode(b64) else {
                println!("error: bad base64 url");
                return 1;
            };
            let url = url.trim().to_string();
            let before = list.len();
            let removed: Vec<(String, String)> =
                list.iter().filter(|(_, u)| *u == url).cloned().collect();
            list.retain(|(_, u)| *u != url);
            if list.len() == before {
                println!("error: 自定义源不存在");
                return 1;
            }
            if !write_custom_sources(&ctx.data, &list) {
                println!("error: write custom_sources.txt failed");
                return 1;
            }
            for (k, u) in &removed {
                let base = custom_cache_base(&ctx.data, k, u);
                for suf in [".txt", ".wild", ".exc.txt", ".exc.wild"] {
                    let _ = std::fs::remove_file(format!("{}{suf}", base.display()));
                }
            }
            println!("ok removed={} total={}", before - list.len(), list.len());
            0
        }
        _ => {
            println!("error: unknown command: {mode}");
            1
        }
    }
}

// ----- 共享状态 / 结果 -----
#[derive(Default, Clone)]
struct DohSync {
    sync: String,
    cloud_n: i64,
    nets_sync: String,
    nets_cloud_n: i64,
}
#[derive(Default, Clone)]
struct KindResult {
    ok: bool,
    unchanged: bool,
    sha: String,
    parse: String,
    parse_secs: i64,
    raw: i64,
    attempts: i64,
    routes: Vec<String>,
    fail_kind: String,
    fail_detail: String,
    src_status: String,
}
struct IncResult {
    block: KindResult,
    allow: KindResult,
    raw_total: i64,
    commit: String,
}
struct Shared {
    ctx: Arc<Ctx>,
    fetcher: Arc<Fetcher>,
    tmpdir: PathBuf,
    end: AtomicI64,
    pref: String,
    force: bool,
    now_ts: i64,
    fp: Fingerprint,
    mod_vc: String,
    prev_disk_block: i64,
    backoff_s: i64,
    orig_block: String,
    orig_allow: String,
    cands_block: Vec<Cand>,
    cands_allow: Vec<Cand>,
    order_cache: Mutex<HashMap<String, Vec<Ordered>>>,
    meta_cache: Mutex<HashMap<String, Option<MetaSha>>>,
    lock_dir: PathBuf,
    lock_token: String,
}
impl Shared {
    fn beat(&self) {
        let holder = self.lock_dir.join("holder");
        let cur = read_lossy_or_empty(&holder);
        if cur.contains(&self.lock_token) {
            let _ = std::fs::write(
                &holder,
                format!("{} {} {}\n", std::process::id(), now_epoch(), self.lock_token),
            );
        }
    }
    fn unlock(&self) {
        let holder = self.lock_dir.join("holder");
        if read_lossy_or_empty(&holder).contains(&self.lock_token) {
            let _ = std::fs::remove_dir_all(&self.lock_dir);
        }
    }
    fn left(&self) -> i64 {
        self.end.load(Ordering::SeqCst) - now_epoch()
    }
    fn ordered(&self, route: &str) -> Vec<Ordered> {
        let mut cache = self.order_cache.lock().unwrap();
        if let Some(v) = cache.get(route) {
            return v.clone();
        }
        let v = fixed_order(&self.cands_block);
        cache.insert(route.to_string(), v.clone());
        v
    }
    fn meta_commit_for(&self, block_sha: &str, allow_sha: &str) -> String {
        for v in self.meta_cache.lock().unwrap().values() {
            if let Some(m) = v {
                if meta_sha_matches("block", block_sha, m)
                    && meta_sha_matches("allow", allow_sha, m)
                {
                    return m.commit.clone();
                }
            }
        }
        String::new()
    }
    fn relay_base(&self) -> String {
        for c in self.cands_block.iter().chain(self.cands_allow.iter()) {
            if c.name == "relay" {
                if let Some(i) = c.url.rfind('/') {
                    return c.url[..=i].to_string();
                }
            }
        }
        "https://rules.1006.ccwu.cc/rules/".to_string()
    }
    fn fetch_meta(&self, route: &str, tag: &str) -> Option<MetaSha> {
        if let Some(v) = self.meta_cache.lock().unwrap().get(route) {
            return v.clone();
        }
        let url = format!("{}meta", self.relay_base());
        let out = self.tmpdir.join(format!("meta_{route}_{tag}.txt"));
        let r = self
            .fetcher
            .fetch_url_capped(route, &url, &out, "allow", 0, &self.end, 10);
        let meta = if r.ok {
            let kv = parse_kv_first(&out);
            let m = MetaSha {
                commit: kv_get(&kv, "commit"),
                block_sha: kv_get(&kv, "block_sha"),
                allow_sha: kv_get(&kv, "allow_sha"),
                allow_raw_sha: kv_get(&kv, "allow_raw_sha"),
            };
            if m.commit.len() == 40 && !m.block_sha.is_empty() {
                Some(m)
            } else {
                None
            }
        } else {
            daemon_log(
                &self.ctx.data,
                &format!(
                    "cloud update: meta fetch failed route={route} kind={} detail={}",
                    r.kind, r.detail
                ),
            );
            None
        };
        self.meta_cache
            .lock()
            .unwrap()
            .insert(route.to_string(), meta.clone());
        meta
    }
}

struct Cleanup {
    ctx: Arc<Ctx>,
    lock_dir: PathBuf,
    lock_token: String,
    wd_pid: std::cell::Cell<i64>,
    tmpdir: std::cell::RefCell<Option<PathBuf>>,
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let wd = self.wd_pid.get();
        if wd > 0 && pid_alive(wd) && proc_cmdline_contains(wd, "cloud-watchdog") {
            kill_pid(wd, crate::sys::SIGTERM);
        }
        if let Some(d) = self.tmpdir.borrow().as_ref() {
            let _ = std::fs::remove_dir_all(d);
        }
        let holder = self.lock_dir.join("holder");
        if read_lossy_or_empty(&holder).contains(&self.lock_token) {
            let _ = std::fs::remove_dir_all(&self.lock_dir);
        }
        let _ = &self.ctx;
    }
}

// ----- Run / 状态文件 -----
struct Run {
    ctx: Arc<Ctx>,
    fetcher: Arc<Fetcher>,
    now: String,
    now_ts: i64,
    i: i64,
    ok_n: i64,
    fail_n: i64,
    routes_tried: String,
    attempts_summary: String,
    proxy_state: String,
    route: String,
    fail_kind: String,
    fail_hint: String,
    block_n: i64,
    allow_n: i64,
    wild_block_n: i64,
    wild_allow_n: i64,
    allow_short: bool,
    allow_kept_n: i64,
    doh: DohSync,
    rules_sync_ok: i64,
    rules_sync_reason: String,
    rules_pruned: i64,
    ecom_block_delta: i64,
    ecom_allow_delta: i64,
    raw_total: i64,
    guard_blocked: i64,
    guard_reason: String,
    wild_dropped: i64,
    src_status: String,
    prev_ok: String,
    prev_success_ts: String,
    disk_after: Option<i64>,
    custom_total: i64,
    custom_ok: i64,
    custom_fail: i64,
}
impl Run {
    fn prev(&self) -> (String, String) {
        if !self.prev_ok.is_empty() || !self.prev_success_ts.is_empty() {
            return (self.prev_ok.clone(), self.prev_success_ts.clone());
        }
        let kv = parse_kv_first(&self.ctx.cloud_status());
        // running 暂态也保留了 last_success，照读。
        (kv_get(&kv, "last_success"), kv_get(&kv, "last_success_ts"))
    }
    fn mark_running(&self) {
        let (prev_ok, prev_ts) = self.prev();
        let kv = parse_kv_first(&self.ctx.cloud_status());
        let keep = |k: &str| kv_get(&kv, k);
        let body = format!(
            "result=running\nlast_update={}\nlast_update_ts={}\nlast_success={prev_ok}\nlast_success_ts={prev_ts}\nstatus=running\nrunning_since={}\nrunning_pid={}\nrunning_ts={}\nerror=\nerror_kind=\nerror_hint=\ncloud_block={}\ncloud_allow={}\ndisk_block={}\ndisk_allow={}\ncloud_doh={}\ndoh_sync={}\ncloud_doh_nets={}\ndoh_nets_sync={}\ncloud_block_wild={}\ncloud_allow_wild={}\nsources_total=2\nsources_ok=0\nsources_fail=0\nproxy={}\nrules_signature=unsigned\n",
            self.now,
            self.now_ts,
            self.now,
            std::process::id(),
            self.now_ts,
            keep("cloud_block"),
            keep("cloud_allow"),
            count_domains(&self.ctx.listdir.join("blocklist.txt")),
            count_domains(&self.ctx.listdir.join("whitelist.txt")),
            keep("cloud_doh"),
            keep("doh_sync"),
            keep("cloud_doh_nets"),
            keep("doh_nets_sync"),
            keep("cloud_block_wild"),
            keep("cloud_allow_wild"),
            self.route,
        );
        write_atomic_pid(&self.ctx.cloud_status(), body.as_bytes());
        let _ = std::fs::write(
            self.ctx.data.join("run/cloud_progress.txt"),
            "phase=download\npct=0\ngot=0\ntotal=0\n",
        );
    }
    fn write_status(&self, result: &str, error: &str) {
        let (prev_ok, prev_ts) = self.prev();
        let success = matches!(result, "ok" | "partial");
        let (last_success, last_success_ts) = if success {
            // r161: last_success 记完成时刻，不是开始时刻（直连全灭
            // 切代理一轮近两分钟，开始时刻会误导诊断/面板）。
            (nora_now(), now_epoch().to_string())
        } else {
            (prev_ok, prev_ts)
        };
        let disk_block = self
            .disk_after
            .unwrap_or_else(|| count_domains(&self.ctx.listdir.join("blocklist.txt")));
        let disk_allow = count_domains(&self.ctx.listdir.join("whitelist.txt"));
        let cloud_block = if self.block_n > 0 { self.block_n } else { disk_block };
        let cloud_allow = if self.allow_short && self.allow_kept_n > 0 {
            self.allow_kept_n
        } else if self.allow_n > 0 {
            self.allow_n
        } else {
            disk_allow
        };
        let kv = parse_kv_first(&self.ctx.cloud_status());
        let doh_sync = if self.doh.sync.is_empty() {
            kv_get(&kv, "doh_sync")
        } else {
            self.doh.sync.clone()
        };
        let doh_nets_sync = if self.doh.nets_sync.is_empty() {
            kv_get(&kv, "doh_nets_sync")
        } else {
            self.doh.nets_sync.clone()
        };
        let cloud_doh = if self.doh.cloud_n > 0 {
            self.doh.cloud_n
        } else {
            kv_get(&kv, "cloud_doh").parse().unwrap_or(0)
        };
        let cloud_doh_nets = if self.doh.nets_cloud_n > 0 {
            self.doh.nets_cloud_n
        } else {
            kv_get(&kv, "cloud_doh_nets").parse().unwrap_or(0)
        };
        let err = if success { "" } else { error };
        let body = format!(
            "result={result}\nlast_update={}\nlast_update_ts={}\nlast_success={last_success}\nlast_success_ts={last_success_ts}\nstatus={result}\nerror={err}\nerror_kind={}\nerror_hint={}\nroutes_tried={}\nattempts={}\ncloud_block={cloud_block}\ncloud_allow={cloud_allow}\ndisk_block={disk_block}\ndisk_allow={disk_allow}\ncloud_doh={cloud_doh}\ndoh_sync={doh_sync}\ncloud_doh_nets={cloud_doh_nets}\ndoh_nets_sync={doh_nets_sync}\ncloud_block_wild={}\ncloud_allow_wild={}\nsources_total={}\nsources_ok={}\nsources_fail={}\nproxy={}\nrules_sync_ok={}\nrules_sync_cloud={}\nrules_sync_local={disk_block}\nrules_sync_reason={}\nrules_pruned={}\necom_block_delta={}\necom_allow_delta={}\ncloud_raw_lines={}\ncloud_parsed_lines={cloud_block}\ncloud_dedup_delta={}\nguard_blocked={}\nguard_reason={}\nrules_signature=unsigned\nrules_signature_note=上游未提供签名，仅 https 传输+条数护栏\nfetch_note={}\nwild_dropped={}\ncustom_total={}\ncustom_ok={}\ncustom_fail={}\n{}",
            self.now,
            self.now_ts,
            if success { "" } else { &self.fail_kind },
            if success { "" } else { &self.fail_hint },
            self.routes_tried,
            self.attempts_summary,
            self.wild_block_n,
            self.wild_allow_n,
            if self.i > 0 { self.i } else { 2 },
            self.ok_n,
            self.fail_n,
            self.proxy_state,
            self.rules_sync_ok,
            if success { cloud_block } else { 0 },
            self.rules_sync_reason,
            self.rules_pruned,
            self.ecom_block_delta,
            self.ecom_allow_delta,
            self.raw_total,
            self.raw_total - cloud_block,
            self.guard_blocked,
            self.guard_reason,
            self.fetcher.note(),
            self.wild_dropped,
            self.custom_total,
            self.custom_ok,
            self.custom_fail,
            head_bytes(&self.src_status, 262144),
        );
        write_atomic_pid(&self.ctx.cloud_status(), body.as_bytes());
        if success {
            // r161: 路线记忆落盘。r160 重写后只读 .route_last_ok
            // 不写，每轮都先直连全灭（约一分钟）再切代理。
            let route = if self.proxy_state == "proxy" {
                "proxy"
            } else {
                self.route.as_str()
            };
            let _ = std::fs::write(
                self.ctx.data.join("run/.route_last_ok"),
                format!("{route} {}\n", now_epoch()),
            );
        }
        let phase = if success { "done" } else { "fail" };
        let pct = if success { 100 } else { 0 };
        let _ = std::fs::write(
            self.ctx.data.join("run/cloud_progress.txt"),
            format!("phase={phase}\npct={pct}\ngot=0\ntotal=0\nerror={err}\n"),
        );
        for f in [
            ".panel_core.cache",
            ".panel_core.cache.ts",
            ".panel_core.last",
            ".panel_core.last.ts",
        ] {
            let _ = std::fs::remove_file(crate::paths::data_path(&self.ctx.data, f));
        }
    }
    fn early_fail(&mut self, msg: &str, kind: &str, hint: &str) -> i32 {
        self.fail_kind = kind.to_string();
        self.fail_hint = hint.to_string();
        self.write_status("fail", msg);
        daemon_log(&self.ctx.data, &format!("cloud update result=fail: {msg}"));
        println!("error: {msg}");
        1
    }
    fn busy_note(&self, msg: &str) -> i32 {
        // 不覆盖正在跑那轮的 running 状态，只回报。
        daemon_log(&self.ctx.data, &format!("cloud update busy: {msg}"));
        println!("busy: {msg}");
        1
    }
}

// ----- 增量（meta 未变零下载 / diff 合并） -----
fn src_status_line(
    idx: i64,
    kind: &str,
    url: &str,
    ok: bool,
    count: i64,
    wild: i64,
    parse: &str,
    bytes: i64,
    raw: i64,
    sha: &str,
    err: &str,
    err_kind: &str,
    via: &str,
    route: &str,
    attempts: i64,
    suspect: i64,
    fresh: &str,
) -> String {
    format!(
        "src_{idx}_kind={kind}\nsrc_{idx}_url={url}\nsrc_{idx}_status={}\nsrc_{idx}_count={count}\nsrc_{idx}_wild={wild}\nsrc_{idx}_parse={parse}\nsrc_{idx}_parse_secs=0\nsrc_{idx}_bytes={bytes}\nsrc_{idx}_raw_lines={raw}\nsrc_{idx}_sha256={sha}\nsrc_{idx}_error={err}\nsrc_{idx}_error_kind={err_kind}\nsrc_{idx}_via={via}\nsrc_{idx}_via_name={via}\nsrc_{idx}_route={route}\nsrc_{idx}_attempts={attempts}\nsrc_{idx}_suspect={suspect}\nsrc_{idx}_fresh={fresh}\n",
        if ok { "ok" } else { "fail" }
    )
}
fn copy_cache_to_parsed(sh: &Shared, kind: &str) -> Option<(i64, i64)> {
    // r160 修复点：meta 未变/diff 前必须把解析缓存（含通配）拷到
    // parsed_{kind}/.wild，否则合并读到空通配、护栏误判 134->0。
    let plain_src = sh.ctx.data.join(format!("run/.cloud_fp_{kind}.txt"));
    let wild_src = sh.ctx.data.join(format!("run/.cloud_fp_{kind}.wild"));
    if !plain_src.exists() {
        return None;
    }
    let plain_dst = sh.tmpdir.join(format!("parsed_{kind}"));
    let wild_dst = sh.tmpdir.join(format!("parsed_{kind}.wild"));
    std::fs::copy(&plain_src, &plain_dst).ok()?;
    if wild_src.exists() {
        std::fs::copy(&wild_src, &wild_dst).ok()?;
    } else {
        std::fs::write(&wild_dst, "").ok()?;
    }
    Some((
        read_lines(&plain_dst).len() as i64,
        read_lines(&wild_dst).len() as i64,
    ))
}
fn try_incremental(
    sh: &Arc<Shared>,
    route: &str,
) -> (Option<IncResult>, (String, String, String, String)) {
    let empty = (String::new(), String::new(), String::new(), String::new());
    let Some(meta) = sh.fetch_meta(route, "inc") else {
        return (None, empty);
    };
    let meta_tuple = (
        meta.commit.clone(),
        meta.block_sha.clone(),
        meta.allow_sha.clone(),
        meta.allow_raw_sha.clone(),
    );
    if sh.force {
        return (None, meta_tuple);
    }
    let fp = &sh.fp;
    if fp.vc != sh.mod_vc || fp.base_commit.is_empty() || fp.block_sha.is_empty() {
        return (None, meta_tuple);
    }
    let unchanged = meta.commit == fp.base_commit
        && meta_sha_matches("block", &fp.block_sha, &meta)
        && meta_sha_matches("allow", &fp.allow_sha, &meta);
    if unchanged {
        let (Some((bc, bw)), Some((ac, aw))) = (
            copy_cache_to_parsed(sh, "block"),
            copy_cache_to_parsed(sh, "allow"),
        ) else {
            daemon_log(
                &sh.ctx.data,
                "cloud update: meta unchanged but parsed cache missing, fallback full",
            );
            return (None, meta_tuple);
        };
        daemon_log(
            &sh.ctx.data,
            &format!(
                "cloud update: meta unchanged commit={}, zero download",
                meta.commit
            ),
        );
        let url = format!("{}diff", sh.relay_base());
        let mk = |idx: i64, kind: &str, count: i64, wild: i64, sha: &str| KindResult {
            ok: true,
            unchanged: true,
            sha: sha.to_string(),
            parse: "diff".into(),
            parse_secs: 0,
            raw: count,
            attempts: 1,
            routes: vec![route.to_string()],
            fail_kind: String::new(),
            fail_detail: String::new(),
            src_status: src_status_line(
                idx, kind, &url, true, count, wild, "diff", 0, count, sha, "", "",
                "relay-diff", route, 1, 0, "authoritative",
            ),
        };
        return (
            Some(IncResult {
                block: mk(1, "block", bc, bw, &fp.block_sha),
                allow: mk(2, "allow", ac, aw, &fp.allow_sha),
                raw_total: bc + ac,
                commit: meta.commit.clone(),
            }),
            meta_tuple,
        );
    }
    // 变了：拉 diff 合并进解析缓存，任一步失败回退全量。
    if copy_cache_to_parsed(sh, "block").is_none() || copy_cache_to_parsed(sh, "allow").is_none() {
        return (None, meta_tuple);
    }
    let diff_url = format!("{}diff?from={}", sh.relay_base(), fp.base_commit);
    let diff_out = sh.tmpdir.join(format!("diff_{route}.txt"));
    let r = sh
        .fetcher
        .fetch_url(route, &diff_url, &diff_out, "block", 0, &sh.end);
    if !r.ok {
        daemon_log(
            &sh.ctx.data,
            &format!(
                "cloud update: diff fetch failed route={route} kind={} detail={}, fallback full",
                r.kind, r.detail
            ),
        );
        return (None, meta_tuple);
    }
    let text = read_lossy_or_empty(&diff_out);
    let head_kv = parse_kv_first(&diff_out);
    if !text.starts_with("#nora-diff") || kv_get(&head_kv, "commit") != meta.commit {
        daemon_log(
            &sh.ctx.data,
            "cloud update: diff header/commit mismatch, fallback full",
        );
        return (None, meta_tuple);
    }
    let mut results: Vec<KindResult> = Vec::new();
    let mut raw_total = 0i64;
    for (idx, kind, sha) in [
        (1i64, "block", meta.block_sha.clone()),
        (2i64, "allow", meta.allow_sha.clone()),
    ] {
        let (plus_raw, minus_raw) = diff_section(&text, kind);
        let mut parsed_sides: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        for (tag, raw_lines) in [("plus", &plus_raw), ("minus", &minus_raw)] {
            let inp = sh.tmpdir.join(format!("diff_{kind}_{tag}.in"));
            let pout = sh.tmpdir.join(format!("diff_{kind}_{tag}.plain"));
            let wout = sh.tmpdir.join(format!("diff_{kind}_{tag}.wild"));
            if !write_lines(&inp, raw_lines)
                || crate::parsecmd::parse_rules_file(&inp, &pout, &wout).is_err()
            {
                daemon_log(
                    &sh.ctx.data,
                    "cloud update: diff parse failed, fallback full",
                );
                return (None, meta_tuple);
            }
            parsed_sides.push((read_lines(&pout), read_lines(&wout)));
        }
        let cache_plain = read_lines(&sh.tmpdir.join(format!("parsed_{kind}")));
        let cache_wild = read_lines(&sh.tmpdir.join(format!("parsed_{kind}.wild")));
        let merged = merge_diff(&cache_plain, &parsed_sides[0].0, &parsed_sides[1].0);
        let merged_wild = merge_diff(&cache_wild, &parsed_sides[0].1, &parsed_sides[1].1);
        let min = if kind == "block" { 1000 } else { 10 };
        if (merged.len() as i64) < min {
            daemon_log(
                &sh.ctx.data,
                "cloud update: diff merged count too small, fallback full",
            );
            return (None, meta_tuple);
        }
        if !write_lines(&sh.tmpdir.join(format!("parsed_{kind}")), &merged)
            || !write_lines(&sh.tmpdir.join(format!("parsed_{kind}.wild")), &merged_wild)
        {
            return (None, meta_tuple);
        }
        raw_total += merged.len() as i64;
        results.push(KindResult {
            ok: true,
            unchanged: false,
            sha: sha.clone(),
            parse: "diff".into(),
            parse_secs: 0,
            raw: merged.len() as i64,
            attempts: 1,
            routes: vec![route.to_string()],
            fail_kind: String::new(),
            fail_detail: String::new(),
            src_status: src_status_line(
                idx,
                kind,
                &format!("{}diff", sh.relay_base()),
                true,
                merged.len() as i64,
                merged_wild.len() as i64,
                "diff",
                file_bytes(&diff_out),
                merged.len() as i64,
                &sha,
                "",
                "",
                "relay-diff",
                route,
                1,
                0,
                "authoritative",
            ),
        });
    }
    daemon_log(
        &sh.ctx.data,
        &format!(
            "cloud update: incremental diff applied lines={} bytes={}",
            text.lines().count(),
            file_bytes(&diff_out)
        ),
    );
    let allow = results.pop().unwrap();
    let block = results.pop().unwrap();
    (
        Some(IncResult {
            block,
            allow,
            raw_total,
            commit: meta.commit.clone(),
        }),
        meta_tuple,
    )
}

// ----- 全量单 kind：三线路固定顺序 -----
fn try_kind(sh: &Arc<Shared>, kind: &str, idx: i64, route: &str) -> KindResult {
    let cands = if kind == "block" {
        &sh.cands_block
    } else {
        &sh.cands_allow
    };
    let ordered = fixed_order(cands);
    let mut routes = vec![route.to_string()];
    let first = try_kind_route(sh, kind, idx, route, &ordered);
    if first.ok {
        return first;
    }
    if route == "direct" && sh.fetcher.proxy_ready() {
        daemon_log(
            &sh.ctx.data,
            &format!("cloud update: {kind} direct all failed, retry via proxy"),
        );
        routes.push("proxy".into());
        let mut second = try_kind_route(sh, kind, idx, "proxy", &ordered);
        second.attempts += first.attempts;
        second.routes = routes;
        return second;
    }
    let mut r = first;
    r.routes = routes;
    r
}
fn try_kind_route(
    sh: &Arc<Shared>,
    kind: &str,
    idx: i64,
    route: &str,
    ordered: &[Ordered],
) -> KindResult {
    let mut attempts = 0i64;
    let mut last_kind = "network".to_string();
    let mut last_detail = "没有可用线路".to_string();
    let min_count: i64 = if kind == "block" { 1000 } else { 10 };
    for cand in ordered {
        attempts += 1;
        sh.beat();
        let _ = std::fs::write(
            sh.ctx.data.join(format!("run/cloud_progress_{kind}.txt")),
            format!(
                "phase=download\ngot=0\ntotal=0\npct=0\nspeed_bps=0\nsource={}\nroute={route}\n",
                cand.name
            ),
        );
        let url = if cand.name == "relay" {
            cand.url.clone()
        } else {
            bust_url(&cand.url, sh.now_ts)
        };
        let dl = sh.tmpdir.join(format!("dl_{kind}_{route}.txt"));
        let r = sh.fetcher.fetch_url(route, &url, &dl, kind, 0, &sh.end);
        if !r.ok {
            last_kind = if r.kind.is_empty() { "network".into() } else { r.kind.clone() };
            last_detail = format!("{} 线路：{}", cand.name, r.detail);
            daemon_log(
                &sh.ctx.data,
                &format!(
                    "cloud update: {kind} via {} route={route} failed kind={} detail={}",
                    cand.name, r.kind, r.detail
                ),
            );
            if sh.backoff_s > 0 {
                std::thread::sleep(Duration::from_secs(sh.backoff_s as u64));
            }
            continue;
        }
        let sha = sha256_16_file(&dl);
        let raw = read_lossy_or_empty(&dl).lines().count() as i64;
        // 指纹命中且解析缓存齐：拷缓存（含通配）免解析。
        let fp_sha = if kind == "block" {
            &sh.fp.block_sha
        } else {
            &sh.fp.allow_sha
        };
        if !sh.force && sh.fp.vc == sh.mod_vc && !sha.is_empty() && sha == *fp_sha {
            if let Some((count, wild)) = copy_cache_to_parsed(sh, kind) {
                if count >= min_count {
                    return KindResult {
                        ok: true,
                        unchanged: true,
                        sha,
                        parse: "cached".into(),
                        parse_secs: 0,
                        raw,
                        attempts,
                        routes: vec![route.to_string()],
                        fail_kind: String::new(),
                        fail_detail: String::new(),
                        src_status: src_status_line(
                            idx, kind, &cand.url, true, count, wild, "cached",
                            file_bytes(&dl), raw, fp_sha, "", "", &cand.name, route,
                            attempts, 0,
                            if cand.name == "relay" { "authoritative" } else { "mirror" },
                        ),
                    };
                }
            }
        }
        let pout = sh.tmpdir.join(format!("parsed_{kind}"));
        let wout = sh.tmpdir.join(format!("parsed_{kind}.wild"));
        let t0 = Instant::now();
        match crate::parsecmd::parse_rules_file(&dl, &pout, &wout) {
            Ok(_) => {}
            Err(e) => {
                last_kind = "parse".into();
                last_detail = format!("{} 线路解析失败：{e}", cand.name);
                continue;
            }
        }
        let count = read_lines(&pout).len() as i64;
        let wild = read_lines(&wout).len() as i64;
        if count < min_count {
            last_kind = "guard".into();
            last_detail = format!("{} 线路只解析出 {count} 条（不足 {min_count}）", cand.name);
            continue;
        }
        // 非权威线路成功：拉 meta 小文件核 sha，不一致再整份核 relay。
        let mut suspect = 0i64;
        let mut fresh = if cand.name == "relay" {
            "authoritative"
        } else {
            "mirror"
        };
        if cand.name != "relay" {
            if let Some(meta) = sh.fetch_meta(route, kind) {
                if meta_sha_matches(kind, &sha, &meta) {
                    fresh = "authoritative";
                } else {
                    suspect = 1;
                    fresh = "stale-mirror";
                    daemon_log(
                        &sh.ctx.data,
                        &format!(
                            "cloud update: {kind} mirror {} sha {sha} != meta, verifying via relay",
                            cand.name
                        ),
                    );
                    if let Some(relay) = ordered.iter().find(|o| o.name == "relay") {
                        attempts += 1;
                        let dl2 = sh.tmpdir.join(format!("dl_{kind}_{route}_relay.txt"));
                        let r2 = sh
                            .fetcher
                            .fetch_url(route, &relay.url, &dl2, kind, 0, &sh.end);
                        if r2.ok {
                            let sha2 = sha256_16_file(&dl2);
                            let raw2 = read_lossy_or_empty(&dl2).lines().count() as i64;
                            if crate::parsecmd::parse_rules_file(&dl2, &pout, &wout).is_ok() {
                                let count2 = read_lines(&pout).len() as i64;
                                let wild2 = read_lines(&wout).len() as i64;
                                if count2 >= min_count {
                                    return KindResult {
                                        ok: true,
                                        unchanged: false,
                                        sha: sha2.clone(),
                                        parse: "rust".into(),
                                        parse_secs: t0.elapsed().as_secs() as i64,
                                        raw: raw2,
                                        attempts,
                                        routes: vec![route.to_string()],
                                        fail_kind: String::new(),
                                        fail_detail: String::new(),
                                        src_status: src_status_line(
                                            idx, kind, &relay.url, true, count2, wild2,
                                            "rust", file_bytes(&dl2), raw2, &sha2, "", "",
                                            "relay", route, attempts, 0, "authoritative",
                                        ),
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = std::fs::write(
            sh.ctx.data.join(format!("run/cloud_progress_{kind}.txt")),
            format!(
                "phase=done\ngot={}\ntotal={}\npct=100\nspeed_bps=0\nsource={}\nroute={route}\n",
                file_bytes(&dl),
                file_bytes(&dl),
                cand.name
            ),
        );
        return KindResult {
            ok: true,
            unchanged: false,
            sha: sha.clone(),
            parse: "rust".into(),
            parse_secs: t0.elapsed().as_secs() as i64,
            raw,
            attempts,
            routes: vec![route.to_string()],
            fail_kind: String::new(),
            fail_detail: String::new(),
            src_status: src_status_line(
                idx, kind, &cand.url, true, count, wild, "rust", file_bytes(&dl),
                raw, &sha, "", "", &cand.name, route, attempts, suspect, fresh,
            ),
        };
    }
    KindResult {
        ok: false,
        unchanged: false,
        sha: String::new(),
        parse: String::new(),
        parse_secs: 0,
        raw: 0,
        attempts,
        routes: vec![route.to_string()],
        fail_kind: last_kind.clone(),
        fail_detail: last_detail.clone(),
        src_status: src_status_line(
            idx, kind, "", false, 0, 0, "", 0, 0, "", &last_detail, &last_kind,
            "", route, attempts, 0, "",
        ),
    }
}

// ----- DoH 表同步（relay，失败保留旧表） -----
fn sync_doh_tables(sh: &Arc<Shared>, route: &str) -> DohSync {
    let mut out = DohSync {
        sync: "fail".into(),
        cloud_n: 0,
        nets_sync: "fail".into(),
        nets_cloud_n: 0,
    };
    let base = sh.relay_base();
    // doh.txt：云端与本地取并集（保留本地新增），条数校验防坏表。
    let dl = sh.tmpdir.join("doh_dl.txt");
    let mut r = sh
        .fetcher
        .fetch_url(route, &format!("{base}doh.txt"), &dl, "allow", 0, &sh.end);
    if !r.ok && route == "direct" && sh.fetcher.proxy_ready() {
        r = sh
            .fetcher
            .fetch_url("proxy", &format!("{base}doh.txt"), &dl, "allow", 0, &sh.end);
    }
    if r.ok {
        let cloud = doh_clean(&read_lossy_or_empty(&dl));
        if (10..=500).contains(&(cloud.len() as i64)) {
            let existing = doh_clean(&read_lossy_or_empty(
                &sh.ctx.listdir.join("doh_hosts.txt"),
            ));
            let mut merged = existing.clone();
            for d in &cloud {
                if !merged.contains(d) {
                    merged.push(d.clone());
                }
            }
            let body = format!(
                "# DoH / HTTPDNS / DoT 端点表（云端 doh.txt 同步，本地新增保留）\n{}\n",
                merged.join("\n")
            );
            write_atomic_pid(&sh.ctx.listdir.join("doh_hosts.txt"), body.as_bytes());
            if sh.ctx.data != sh.ctx.listdir {
                write_atomic_pid(&sh.ctx.data.join("lists/doh_hosts.txt"), body.as_bytes());
            }
            out.sync = "ok".into();
            out.cloud_n = cloud.len() as i64;
        } else {
            daemon_log(
                &sh.ctx.data,
                &format!(
                    "cloud update: doh.txt count {} out of range, keep old table",
                    cloud.len()
                ),
            );
        }
    } else {
        daemon_log(
            &sh.ctx.data,
            &format!("cloud update: doh sync failed kind={} detail={}", r.kind, r.detail),
        );
    }
    let dl2 = sh.tmpdir.join("doh_nets_dl.txt");
    let mut r2 = sh.fetcher.fetch_url(
        route,
        &format!("{base}doh_nets.txt"),
        &dl2,
        "allow",
        0,
        &sh.end,
    );
    if !r2.ok && route == "direct" && sh.fetcher.proxy_ready() {
        r2 = sh.fetcher.fetch_url(
            "proxy",
            &format!("{base}doh_nets.txt"),
            &dl2,
            "allow",
            0,
            &sh.end,
        );
    }
    if r2.ok {
        let cloud = doh_nets_clean(&read_lossy_or_empty(&dl2));
        if (5..=500).contains(&(cloud.len() as i64)) {
            let existing = doh_nets_clean(&read_lossy_or_empty(
                &sh.ctx.listdir.join("doh_nets.txt"),
            ));
            let mut merged = existing.clone();
            for d in &cloud {
                if !merged.contains(d) {
                    merged.push(d.clone());
                }
            }
            let body = format!(
                "# DoH IP 表（云端 doh_nets.txt 同步，本地新增保留）\n{}\n",
                merged.join("\n")
            );
            write_atomic_pid(&sh.ctx.listdir.join("doh_nets.txt"), body.as_bytes());
            if sh.ctx.data != sh.ctx.listdir {
                write_atomic_pid(&sh.ctx.data.join("lists/doh_nets.txt"), body.as_bytes());
            }
            out.nets_sync = "ok".into();
            out.nets_cloud_n = cloud.len() as i64;
        } else {
            daemon_log(
                &sh.ctx.data,
                &format!(
                    "cloud update: doh_nets.txt count {} out of range, keep old table",
                    cloud.len()
                ),
            );
        }
    } else {
        daemon_log(
            &sh.ctx.data,
            &format!(
                "cloud update: doh_nets sync failed kind={} detail={}",
                r2.kind, r2.detail
            ),
        );
    }
    out
}

// ----- 自定义源合并（护栏之后） -----
fn parse_custom_raw(
    sh: &Arc<Shared>,
    tag: &str,
    raw_path: &Path,
) -> Option<(Vec<String>, Vec<String>, Vec<String>, Vec<String>)> {
    // 任意 https 规则源：||domain^ / @@||例外 / 0.0.0.0 hosts /
    // 纯域名 / 通配，统一走 parsecmd。@@ 例外行单独解析，
    // 合并时进放行侧，不会把例外误当拦截。
    let text = read_lossy_or_empty(raw_path);
    let (mut main_lines, mut exc_lines) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("@@") {
            exc_lines.push(t[2..].to_string());
        } else {
            main_lines.push(line.to_string());
        }
    }
    let mut sides = Vec::new();
    for (side, lines) in [("main", &main_lines), ("exc", &exc_lines)] {
        let inp = sh.tmpdir.join(format!("custom_{tag}_{side}.in"));
        let pout = sh.tmpdir.join(format!("custom_{tag}_{side}.plain"));
        let wout = sh.tmpdir.join(format!("custom_{tag}_{side}.wild"));
        if !write_lines(&inp, lines)
            || crate::parsecmd::parse_rules_file(&inp, &pout, &wout).is_err()
        {
            return None;
        }
        sides.push((read_lines(&pout), read_lines(&wout)));
    }
    let exc = sides.pop().unwrap();
    let main = sides.pop().unwrap();
    Some((main.0, main.1, exc.0, exc.1))
}
fn merge_into(dst: &mut Vec<String>, add: &[String]) -> i64 {
    let mut seen: HashSet<String> = dst.iter().cloned().collect();
    let mut n = 0i64;
    for a in add {
        if seen.insert(a.clone()) {
            dst.push(a.clone());
            n += 1;
        }
    }
    n
}
#[allow(clippy::too_many_arguments)]
fn apply_custom_sources(
    sh: &Arc<Shared>,
    route: &str,
    list: &[(String, String)],
    block: &mut Vec<String>,
    allow: &mut Vec<String>,
    block_wild: &mut Vec<String>,
    allow_wild: &mut Vec<String>,
) -> (String, i64, i64) {
    let (mut ok_n, mut fail_n) = (0i64, 0i64);
    let mut status = String::new();
    let mut proxy_checked: Option<bool> = None;
    for (i, (kind, url)) in list.iter().enumerate() {
        sh.beat();
        let tag = format!("{i}");
        let dl = sh.tmpdir.join(format!("custom_dl_{i}.txt"));
        let mut r = sh.fetcher.fetch_url(route, url, &dl, kind, 0, &sh.end);
        if !r.ok && route == "direct" {
            let ready = *proxy_checked.get_or_insert_with(|| sh.fetcher.proxy_ready());
            if ready {
                r = sh.fetcher.fetch_url("proxy", url, &dl, kind, 0, &sh.end);
            }
        }
        let cache = custom_cache_base(&sh.ctx.data, kind, url);
        let parsed = if r.ok {
            parse_custom_raw(sh, &tag, &dl).filter(|(p, w, ep, ew)| {
                !(p.is_empty() && w.is_empty() && ep.is_empty() && ew.is_empty())
            })
        } else {
            None
        };
        let (plain, wild, exc_plain, exc_wild, state) = match parsed {
            Some((p, w, ep, ew)) => {
                let _ = write_lines(&PathBuf::from(format!("{}.txt", cache.display())), &p);
                let _ = write_lines(&PathBuf::from(format!("{}.wild", cache.display())), &w);
                let _ = write_lines(
                    &PathBuf::from(format!("{}.exc.txt", cache.display())),
                    &ep,
                );
                let _ = write_lines(
                    &PathBuf::from(format!("{}.exc.wild", cache.display())),
                    &ew,
                );
                ok_n += 1;
                (p, w, ep, ew, "ok")
            }
            None => {
                // 拉取/解析失败用上次缓存，不清空；无缓存记 fail 跳过。
                let p = read_lines(&PathBuf::from(format!("{}.txt", cache.display())));
                let w = read_lines(&PathBuf::from(format!("{}.wild", cache.display())));
                let ep = read_lines(&PathBuf::from(format!("{}.exc.txt", cache.display())));
                let ew = read_lines(&PathBuf::from(format!("{}.exc.wild", cache.display())));
                if p.is_empty() && w.is_empty() && ep.is_empty() && ew.is_empty() {
                    fail_n += 1;
                    daemon_log(
                        &sh.ctx.data,
                        &format!(
                            "cloud update: custom source {kind} {url} failed kind={} detail={} (no cache)",
                            r.kind, r.detail
                        ),
                    );
                    status.push_str(&format!(
                        "custom_{}_kind={kind}\ncustom_{}_url={url}\ncustom_{}_status=fail\ncustom_{}_count=0\n",
                        i + 1,
                        i + 1,
                        i + 1,
                        i + 1
                    ));
                    continue;
                }
                fail_n += 1;
                daemon_log(
                    &sh.ctx.data,
                    &format!(
                        "cloud update: custom source {kind} {url} failed, using cache"
                    ),
                );
                (p, w, ep, ew, "cache")
            }
        };
        let (wild_kept, _) = filter_wild(&wild);
        let (exc_wild_kept, _) = filter_wild(&exc_wild);
        let added = if kind == "block" {
            merge_into(block, &plain) + merge_into(block_wild, &wild_kept)
        } else {
            merge_into(allow, &plain) + merge_into(allow_wild, &wild_kept)
        };
        // @@ 例外恒进放行侧（allow 源的例外同理）。
        let exc_added = merge_into(allow, &exc_plain) + merge_into(allow_wild, &exc_wild_kept);
        status.push_str(&format!(
            "custom_{}_kind={kind}\ncustom_{}_url={url}\ncustom_{}_status={state}\ncustom_{}_count={}\ncustom_{}_added={}\n",
            i + 1,
            i + 1,
            i + 1,
            i + 1,
            plain.len() + wild_kept.len(),
            i + 1,
            added + exc_added
        ));
    }
    (status, ok_n, fail_n)
}

// ---------- probe-sources ----------

#[derive(Clone, Debug, PartialEq)]
struct ProbeEntry {
    kind: String,
    name: String,
    url: String,
}
fn probe_entries(view: &[String]) -> Vec<ProbeEntry> {
    let mut out = Vec::new();
    for raw in view {
        let line = raw.replace('\r', "");
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kind, name, url) = if let Some(rest) = line.strip_prefix("mirror ") {
            let mut it = rest.splitn(3, ' ');
            let kind = it.next().unwrap_or("").to_string();
            let url = it.next().unwrap_or("").to_string();
            let mut name = it.next().unwrap_or("").to_string();
            if name == url || name.is_empty() {
                name = url
                    .strip_prefix("https://")
                    .unwrap_or(&url)
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            (kind, name, url)
        } else if line.starts_with("block ") || line.starts_with("allow ") {
            let (kind, url) = line.split_once(' ').unwrap();
            (kind.to_string(), "primary".to_string(), url.to_string())
        } else {
            continue;
        };
        if !route_kept(&name, &url) {
            continue;
        }
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            continue;
        }
        out.push(ProbeEntry { kind, name, url });
    }
    out
}
/// 每名一条探针地址：block 优先，顺序按首次出现。
fn probe_list(entries: &[ProbeEntry]) -> Vec<(String, String)> {
    let mut order: Vec<String> = Vec::new();
    let mut url_of: HashMap<String, String> = HashMap::new();
    for e in entries {
        if !url_of.contains_key(&e.name) {
            order.push(e.name.clone());
            url_of.insert(e.name.clone(), e.url.clone());
        } else if e.kind == "block" {
            url_of.insert(e.name.clone(), e.url.clone());
        }
    }
    order
        .into_iter()
        .map(|n| {
            let u = url_of.get(&n).cloned().unwrap_or_default();
            (n, u)
        })
        .collect()
}

pub fn probe_sources_cmd() -> i32 {
    // 测速已取消：只列三条固定线路，不发网络探针。
    let ctx = Arc::new(Ctx::new());
    let view = build_view(&ctx);
    if view.is_empty() {
        println!("error: no rule_sources.txt");
        return 1;
    }
    for e in probe_entries(&view) {
        println!("{}\t{}\t{}\t-1", e.kind, e.name, e.url);
    }
    0
}

pub fn update_rules_cmd(args: &[String]) -> i32 {
    let ctx = Arc::new(Ctx::new());
    let fetcher = Arc::new(Fetcher::new(ctx.clone()));
    // 参数：--force / --source <名|URL> / --retry-proxy（内部标记，
    // 语义保留为先等代理——现路线逻辑已覆盖，接受但不改变行为，
    // 与 shell 一致：shell 里 retry_proxy 设了也未再被读）。
    let (mut force, mut pref) = (false, String::new());
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--force" => force = true,
            "--source" => {
                i += 1;
                if i >= args.len() {
                    println!("error: --source needs a value");
                    return 1;
                }
                pref = args[i].clone();
            }
            "--retry-proxy" => {}
            a if a.starts_with("--source=") => {
                pref = a["--source=".len()..].to_string();
            }
            a => {
                println!("error: bad argument: {a}");
                return 1;
            }
        }
        i += 1;
    }
    if pref.is_empty() {
        let cs = ctx.cfg_get("CLOUD_SOURCE");
        if !cs.is_empty()
            && cs != "auto"
            && cs
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            pref = cs;
        }
    }
    if !valid_pref(&pref) {
        println!("error: bad --source value");
        return 1;
    }
    // 取消手动选择：旧 CLOUD_SOURCE/--source 一律忽略，固定自动
    // 三线路顺序，增量 diff 也不再被手动源跳过。
    pref = String::new();
    let mut run = Run {
        ctx: ctx.clone(),
        fetcher: fetcher.clone(),
        now: nora_now(),
        now_ts: now_epoch(),
        i: 0,
        ok_n: 0,
        fail_n: 0,
        routes_tried: String::new(),
        attempts_summary: String::new(),
        proxy_state: "direct".into(),
        route: "direct".into(),
        fail_kind: String::new(),
        fail_hint: String::new(),
        block_n: 0,
        allow_n: 0,
        wild_block_n: 0,
        wild_allow_n: 0,
        allow_short: false,
        allow_kept_n: 0,
        doh: DohSync::default(),
        rules_sync_ok: 0,
        rules_sync_reason: String::new(),
        rules_pruned: 0,
        ecom_block_delta: 0,
        ecom_allow_delta: 0,
        raw_total: 0,
        guard_blocked: 0,
        guard_reason: String::new(),
        wild_dropped: 0,
        src_status: String::new(),
        prev_ok: String::new(),
        prev_success_ts: String::new(),
        disk_after: None,
        custom_total: 0,
        custom_ok: 0,
        custom_fail: 0,
    };
    if ctx.cfg_get("CLOUD_RULES") == "0" {
        return run.early_fail(
            "云端规则已关闭（CLOUD_RULES=0），未下载，旧名单保留",
            "config",
            "在面板打开云端规则后再更新",
        );
    }
    let src_exists = ctx.sources().exists() || ctx.moddir.join("data/lists/rule_sources.txt").exists();
    if !src_exists {
        return run.early_fail(
            "找不到订阅源清单 rule_sources.txt，未下载，旧名单保留",
            "config",
            "恢复订阅源清单后重试",
        );
    }
    recover_stale(&ctx, false);
    let lock_stale_s = parse_digits(&ctx.cfg_get("CLOUD_LOCK_STALE_S"))
        .unwrap_or(300)
        .min(300);
    let lock_token = token();
    // 云端锁：holder="pid 时间 token"，stale 只认 holder 死/心跳超时。
    let lock_dir = ctx.data.join("run/.cloud_update.lock");
    let _ = std::fs::create_dir_all(&ctx.data);
    if std::fs::create_dir(&lock_dir).is_err() {
        let mut holder = read_lossy_or_empty(&lock_dir.join("holder"));
        let parse_holder = |h: &str| -> (i64, i64) {
            let mut it = h.split_whitespace();
            (
                it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
                it.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            )
        };
        let (mut hpid, mut hts) = parse_holder(&holder);
        let mut hold_age = if hts > 0 { run.now_ts - hts } else { 0 };
        let mut stale = hold_age >= lock_stale_s && hts > 0;
        if hpid <= 0 {
            let mt = std::fs::metadata(&lock_dir)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let lock_age = (run.now_ts - mt).max(0);
            if lock_age < 30 {
                for _ in 0..5 {
                    std::thread::sleep(Duration::from_secs(1));
                    holder = read_lossy_or_empty(&lock_dir.join("holder"));
                    if !holder.is_empty() {
                        break;
                    }
                }
                let (p, t) = parse_holder(&holder);
                hpid = p;
                hts = t;
                if hts > 0 {
                    hold_age = run.now_ts - hts;
                }
                if hpid <= 0 {
                    if lock_age >= 30 {
                        stale = true;
                    }
                } else if !pid_alive(hpid) {
                    stale = true;
                }
                if holder.is_empty() && !stale {
                    return run.busy_note("另一轮更新刚启动，稍后再试（锁）");
                }
            } else {
                stale = true;
            }
        } else if !pid_alive(hpid) {
            stale = true;
        }
        if hpid == std::process::id() as i64 {
            stale = true;
        }
        if stale {
            daemon_log(
                &ctx.data,
                &format!(
                    "cloud update: clearing stale lock (holder={} age={}s limit={}s)",
                    holder.trim(),
                    hold_age,
                    lock_stale_s
                ),
            );
            if read_lossy_or_empty(&lock_dir.join("holder")) == holder {
                let stale_dir = ctx
                    .data
                    .join(format!("run/.cloud_update.lock.stale.{}", std::process::id()));
                if std::fs::rename(&lock_dir, &stale_dir).is_ok() {
                    let _ = std::fs::remove_dir_all(&stale_dir);
                }
            }
            if std::fs::create_dir(&lock_dir).is_err() {
                return run.busy_note(&format!(
                    "另一轮更新正在进行，稍后再试（锁 holder={}）",
                    holder.trim()
                ));
            }
        } else {
            return run.busy_note(&format!(
                "另一轮更新正在进行（pid {hpid}，已运行 {hold_age} 秒），稍后再试"
            ));
        }
    }
    let _ = std::fs::write(
        lock_dir.join("holder"),
        format!("{} {} {}\n", std::process::id(), run.now_ts, lock_token),
    );
    let cleanup = Cleanup {
        ctx: ctx.clone(),
        lock_dir: lock_dir.clone(),
        lock_token: lock_token.clone(),
        wd_pid: std::cell::Cell::new(0),
        tmpdir: std::cell::RefCell::new(None),
    };
    let upd_max = parse_digits(&ctx.cfg_get("CLOUD_UPDATE_MAX_S"))
        .unwrap_or(180)
        .clamp(60, 180);
    let upd_end = run.now_ts + upd_max;
    // 整轮看门狗（detached 自身子命令）。
    let exe = self_exe(&ctx.moddir).to_string_lossy().into_owned();
    let wd_pid = spawn_detached(
        &ctx,
        &[
            exe,
            "cloud-watchdog".into(),
            std::process::id().to_string(),
            upd_end.to_string(),
            upd_max.to_string(),
        ],
    );
    cleanup.wd_pid.set(wd_pid);
    daemon_log(
        &ctx.data,
        &format!("cloud update: watchdog armed pid={wd_pid} deadline={upd_max}s"),
    );
    run.mark_running();
    let Some(tmpdir) = unique_dir(&ctx.data, ".cloud_tmp") else {
        return run.early_fail(
            "无法创建临时目录，未下载，旧名单保留",
            "local",
            "检查数据目录空间与权限",
        );
    };
    *cleanup.tmpdir.borrow_mut() = Some(tmpdir.clone());
    let view = build_view(&ctx);
    let mut orig_block = orig_url(&view, "block");
    let mut orig_allow = orig_url(&view, "allow");
    ensure_download_whitelist(&ctx, &view);
    let mut cands_block = build_candidates(&view, "block", &orig_block);
    let mut cands_allow = build_candidates(&view, "allow", &orig_allow);
    if cands_block.is_empty() || cands_allow.is_empty() {
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update: candidates empty (block={} allow={}), rebuilding source view",
                cands_block.len(),
                cands_allow.len()
            ),
        );
        let view2 = build_view(&ctx);
        orig_block = orig_url(&view2, "block");
        orig_allow = orig_url(&view2, "allow");
        cands_block = build_candidates(&view2, "block", &orig_block);
        cands_allow = build_candidates(&view2, "allow", &orig_allow);
    }
    if cands_block.is_empty() {
        cands_block = vec![
            Cand {
                name: "relay".into(),
                url: "https://rules.1006.ccwu.cc/rules/blacklist.txt".into(),
            },
            Cand {
                name: "primary".into(),
                url: "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/blacklist.txt"
                    .into(),
            },
            Cand {
                name: "quantil".into(),
                url: "https://quantil.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/blacklist.txt"
                    .into(),
            },
        ];
        if orig_block.is_empty() {
            orig_block =
                "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/blacklist.txt".into();
        }
        daemon_log(
            &ctx.data,
            "cloud update: block candidates still empty, using hardcoded relay+cdn fallback",
        );
    }
    if cands_allow.is_empty() {
        cands_allow = vec![
            Cand {
                name: "relay".into(),
                url: "https://rules.1006.ccwu.cc/rules/whitelist.txt".into(),
            },
            Cand {
                name: "primary".into(),
                url: "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/whitelist.txt"
                    .into(),
            },
            Cand {
                name: "quantil".into(),
                url: "https://quantil.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/whitelist.txt"
                    .into(),
            },
        ];
        if orig_allow.is_empty() {
            orig_allow =
                "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/whitelist.txt".into();
        }
        daemon_log(
            &ctx.data,
            "cloud update: allow candidates still empty, using hardcoded relay+cdn fallback",
        );
    }
    let prop = ctx.module_prop_kv();
    let mod_vc = kv_get(&prop, "versionCode").trim().to_string();
    let backoff_s = parse_digits(&ctx.cfg_get("CLOUD_RETRY_BACKOFF_S"))
        .unwrap_or(1)
        .min(10);
    let sh = Arc::new(Shared {
        ctx: ctx.clone(),
        fetcher: fetcher.clone(),
        tmpdir: tmpdir.clone(),
        end: AtomicI64::new(upd_end),
        pref: pref.clone(),
        force,
        now_ts: run.now_ts,
        fp: load_fingerprint(&ctx.data),
        mod_vc,
        prev_disk_block: count_domains(&ctx.listdir.join("blocklist.txt")),
        backoff_s,
        orig_block,
        orig_allow,
        cands_block,
        cands_allow,
        order_cache: Mutex::new(HashMap::new()),
        meta_cache: Mutex::new(HashMap::new()),
        lock_dir: lock_dir.clone(),
        lock_token: lock_token.clone(),
    });
    // 起始路线：上轮 proxy 成功且 24h 内先 proxy，否则直连。
    let route_last = read_lossy_or_empty(&ctx.data.join("run/.route_last_ok"));
    let mut rl = route_last.split_whitespace();
    let (rl_name, rl_at) = (
        rl.next().unwrap_or("").to_string(),
        rl.next().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
    );
    if rl_name == "proxy" && (0..86400).contains(&(now_epoch() - rl_at)) && fetcher.proxy_ready() {
        run.route = "proxy".into();
    } else {
        run.route = "direct".into();
    }
    run.proxy_state = run.route.clone();
    run.routes_tried = run.route.clone();
    daemon_log(
        &ctx.data,
        &format!(
            "cloud update: start route={} pref={}",
            run.route,
            if pref.is_empty() { "auto" } else { &pref }
        ),
    );
    run.i = 2;
    let (mut inc, mut meta) = try_incremental(&sh, &run.route);
    if inc.is_none() && run.route == "direct" && fetcher.proxy_ready() {
        // 直连 meta 失败（开机 DNS 未稳）切代理重试增量，不直接全量
        let (inc2, meta2) = try_incremental(&sh, "proxy");
        if inc2.is_some() {
            inc = inc2;
            meta = meta2;
            run.route = "proxy".into();
            run.proxy_state = "proxy".into();
            run.routes_tried = "direct proxy".into();
        }
    }
    let (meta_commit, meta_block_sha, meta_allow_sha, meta_allow_raw_sha) = meta;
    // 增量路径已拿到的 meta 预置给全量路径做镜像 sha 核对，
    // 免得镜像成功后再拉一次 meta。
    if meta_commit.len() == 40 {
        sh.meta_cache.lock().unwrap().insert(
            run.route.clone(),
            Some(MetaSha {
                commit: meta_commit.clone(),
                block_sha: meta_block_sha.clone(),
                allow_sha: meta_allow_sha.clone(),
                allow_raw_sha: meta_allow_raw_sha.clone(),
            }),
        );
    }
    let mut parse_summary = String::new();
    let mut go_all = true;
    let (block_res, allow_res);
    let mut inc_ok = false;
    if let Some(inc) = inc {
        inc_ok = true;
        run.ok_n = 2;
        run.fail_n = 0;
        run.raw_total = inc.raw_total;
        parse_summary = if inc.block.unchanged {
            "block:meta:0s allow:meta:0s ".to_string()
        } else {
            "block:diff:0s allow:diff:0s ".to_string()
        };
        run.attempts_summary = "block:attempts=1,ok=1 allow:attempts=1,ok=1".into();
        run.src_status = format!(
            "{}{}mirror_pref={}\n",
            head_bytes(&inc.block.src_status, 65536),
            head_bytes(&inc.allow.src_status, 65536),
            if pref.is_empty() { "auto" } else { &pref }
        );
        block_res = inc.block;
        allow_res = inc.allow;
        // inc_commit 借 meta_commit 表达（meta 已确认当前 commit）。
        let _ = &inc.commit;
    } else {
        // 预生成当前路线排序（并行 kind 共用，不并发重测速）。
        let _ = sh.ordered(&run.route);
        run.src_status = format!(
            "mirror_pref={}\n",
            if pref.is_empty() { "auto" } else { &pref }
        );
        let sh_b = sh.clone();
        let route_b = run.route.clone();
        let hb = std::thread::spawn(move || try_kind(&sh_b, "block", 1, &route_b));
        let sh_a = sh.clone();
        let route_a = run.route.clone();
        let ha = std::thread::spawn(move || try_kind(&sh_a, "allow", 2, &route_a));
        block_res = hb.join().unwrap_or_else(|_| KindResult {
            fail_kind: "local".into(),
            fail_detail: "下载子进程无结果（异常退出，未下载）".into(),
            src_status: "src_1_kind=block\nsrc_1_url=\nsrc_1_status=fail\nsrc_1_count=0\nsrc_1_wild=0\nsrc_1_error=下载子进程无结果（异常退出，未下载）\nsrc_1_error_kind=local\nsrc_1_attempts=0\n".into(),
            ..Default::default()
        });
        allow_res = ha.join().unwrap_or_else(|_| KindResult {
            fail_kind: "local".into(),
            fail_detail: "下载子进程无结果（异常退出，未下载）".into(),
            src_status: "src_2_kind=allow\nsrc_2_url=\nsrc_2_status=fail\nsrc_2_count=0\nsrc_2_wild=0\nsrc_2_error=下载子进程无结果（异常退出，未下载）\nsrc_2_error_kind=local\nsrc_2_attempts=0\n".into(),
            ..Default::default()
        });
        sh.beat();
        for (kind, r) in [("block", &block_res), ("allow", &allow_res)] {
            if !run.attempts_summary.is_empty() {
                run.attempts_summary.push(' ');
            }
            run.attempts_summary.push_str(&format!(
                "{kind}:attempts={},ok={}",
                r.attempts, r.ok as i64
            ));
            for rt in &r.routes {
                if !run.routes_tried.split_whitespace().any(|x| x == rt) {
                    run.routes_tried.push(' ');
                    run.routes_tried.push_str(rt);
                }
            }
            if r.ok {
                run.ok_n += 1;
                if r.parse != "rust" {
                    go_all = false;
                }
                parse_summary.push_str(&format!("{kind}:{}:{}s ", r.parse, r.parse_secs));
                run.raw_total += r.raw;
            } else {
                run.fail_n += 1;
            }
            run.src_status.push_str(&head_bytes(&r.src_status, 65536));
        }
        if run.routes_tried.split_whitespace().any(|x| x == "proxy") {
            run.proxy_state = "proxy".into();
            // r161: 名单靠代理才下来，DoH 表同步别再直连白等超时。
            run.route = "proxy".into();
        }
        if run.ok_n == 0 {
            go_all = false;
        }
    }
    let inc_commit = if inc_ok {
        meta_commit.clone()
    } else {
        String::new()
    };

    let custom_list = read_custom_sources(&ctx.data);
    // 内容未变早退：不合并、不落盘、不重启，只刷新成功时间。
    // 有自定义源（或上轮有、本轮已删）不早退，增删要落盘生效。
    if !force
        && custom_list.is_empty()
        && sh.fp.custom_total == 0
        && block_res.ok
        && allow_res.ok
        && block_res.unchanged
        && allow_res.unchanged
        && sh.fp.doh_sync == "ok"
        && sh.fp.doh_nets_sync == "ok"
        && !sh.fp.disk_stamp.is_empty()
        && disk_stamp(&ctx) == sh.fp.disk_stamp
    {
        let _ = std::fs::write(
            ctx.data.join("run/cloud_progress.txt"),
            "phase=done\npct=100\ngot=0\ntotal=0\n",
        );
        for f in [
            ".panel_core.cache",
            ".panel_core.cache.ts",
            ".panel_core.last",
            ".panel_core.last.ts",
        ] {
            let _ = std::fs::remove_file(crate::paths::data_path(&ctx.data, f));
        }
        let body = format!(
            "result=ok\nlast_update={}\nlast_update_ts={}\nlast_success={}\nlast_success_ts={}\nstatus=ok\nerror=\nerror_kind=\nerror_hint=\nroutes_tried={}\nattempts={}\ncloud_block={}\ncloud_allow={}\ndisk_block={}\ndisk_allow={}\ncloud_doh={}\ndoh_sync={}\ncloud_doh_nets={}\ndoh_nets_sync={}\ncloud_block_wild={}\ncloud_allow_wild={}\nsources_total={}\nsources_ok={}\nsources_fail={}\nproxy={}\nrules_sync_ok=1\nrules_sync_cloud={}\nrules_sync_local={}\nrules_sync_reason=\nrules_pruned=0\ncloud_raw_lines={}\ncloud_parsed_lines={}\ncloud_dedup_delta={}\nguard_blocked=0\nguard_reason=\nrules_signature=unsigned\nrules_signature_note=上游未提供签名，仅 https 传输+条数护栏\nfetch_note={}\nwild_dropped=0\nunchanged=1\n{}",
            run.now, run.now_ts, run.now, run.now_ts,
            run.routes_tried, run.attempts_summary,
            sh.fp.block_n, sh.fp.allow_n, sh.fp.disk_block, sh.fp.disk_allow,
            sh.fp.doh_n, sh.fp.doh_sync, sh.fp.doh_nets_n, sh.fp.doh_nets_sync,
            sh.fp.block_nw, sh.fp.allow_nw,
            run.i, run.ok_n, run.fail_n, run.proxy_state,
            sh.fp.block_n, sh.fp.disk_block,
            run.raw_total, sh.fp.block_n, run.raw_total - sh.fp.block_n,
            fetcher.note(),
            head_bytes(&run.src_status, 262144)
        );
        write_atomic_pid(&ctx.cloud_status(), body.as_bytes());
        // r161: 未变早退同样记路线，下轮先走上次成功的路线。
        let _ = std::fs::write(
            ctx.data.join("run/.route_last_ok"),
            format!("{} {}\n", run.route, now_epoch()),
        );
        let modver = kv_get(&prop, "version");
        write_atomic_pid(
            &ctx.data.join("run/rules_sync.state"),
            format!(
                "dirty=0\nreason=synced\nsynced_at={}\nsynced_block={}\nmodule_version={modver}\n",
                run.now, sh.fp.block_n
            )
            .as_bytes(),
        );
        if !inc_commit.is_empty() && sh.fp.base_commit != inc_commit {
            let fp_body = format!(
                "version_code={}\nblock_sha={}\nblock_n={}\nblock_nw={}\nallow_sha={}\nallow_n={}\nallow_nw={}\ndisk_stamp={}\ndisk_block={}\ndisk_allow={}\ndoh_sync={}\ndoh_n={}\ndoh_nets_sync={}\ndoh_nets_n={}\nbase_commit={inc_commit}\ncloud_block_n={}\ncloud_allow_n={}\ncloud_block_wild={}\ncloud_allow_wild={}\ncustom_total={}\n",
                sh.fp.vc, sh.fp.block_sha, sh.fp.block_n, sh.fp.block_nw,
                sh.fp.allow_sha, sh.fp.allow_n, sh.fp.allow_nw, sh.fp.disk_stamp,
                sh.fp.disk_block, sh.fp.disk_allow, sh.fp.doh_sync, sh.fp.doh_n,
                sh.fp.doh_nets_sync, sh.fp.doh_nets_n,
                sh.fp.cloud_block_n, sh.fp.cloud_allow_n, sh.fp.cloud_block_wild,
                sh.fp.cloud_allow_wild, sh.fp.custom_total
            );
            write_atomic_pid(&ctx.data.join("run/.cloud_fp"), fp_body.as_bytes());
        }
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update result=ok: content unchanged (fingerprint hit block={} allow={}), parse/merge/restart skipped block={} allow={}",
                block_res.sha, allow_res.sha, sh.fp.block_n, sh.fp.allow_n
            ),
        );
        sh.unlock();
        println!(
            "ok block={} allow={} wild_block={} wild_allow={} signature=unsigned unchanged=1",
            sh.fp.block_n, sh.fp.allow_n, sh.fp.block_nw, sh.fp.allow_nw
        );
        return 0;
    }
    // 合并：下到的 kind 用解析结果，没下到的为空走阈值裁决。
    let merge_lines = |kind: &str, ok: bool, wild: bool| -> Vec<String> {
        if !ok {
            return Vec::new();
        }
        let name = if wild {
            format!("parsed_{kind}.wild")
        } else {
            format!("parsed_{kind}")
        };
        let lines = read_lines(&tmpdir.join(name));
        if go_all {
            lines
        } else {
            let mut v: Vec<String> = lines
                .into_iter()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            v.sort();
            v
        }
    };
    let mut block_merged = merge_lines("block", block_res.ok, false);
    let mut allow_merged = merge_lines("allow", allow_res.ok, false);
    let (mut block_wild_merged, drop_b) = filter_wild(&merge_lines("block", block_res.ok, true));
    let (mut allow_wild_merged, drop_a) = filter_wild(&merge_lines("allow", allow_res.ok, true));
    run.wild_dropped = drop_b + drop_a;
    if run.wild_dropped > 0 {
        daemon_log(
            &ctx.data,
            &format!("cloud update: dropped over-broad wildcards block={drop_b} allow={drop_a}"),
        );
    }
    run.block_n = block_merged.len() as i64;
    run.allow_n = allow_merged.len() as i64;
    run.wild_block_n = block_wild_merged.len() as i64;
    run.wild_allow_n = allow_wild_merged.len() as i64;
    let _ = write_lines(&tmpdir.join("block_merged.txt"), &block_merged);
    let _ = write_lines(&tmpdir.join("allow_merged.txt"), &allow_merged);
    let _ = write_lines(&tmpdir.join("block_wild_merged.txt"), &block_wild_merged);
    let _ = write_lines(&tmpdir.join("allow_wild_merged.txt"), &allow_wild_merged);
    sh.beat();
    if !block_res.ok && !block_res.fail_kind.is_empty() {
        run.fail_kind = block_res.fail_kind.clone();
        run.fail_hint = fail_human(
            "block",
            &block_res.fail_kind,
            &block_res.fail_detail,
            block_res.attempts,
            &run.routes_tried,
        );
    } else if !allow_res.ok && !allow_res.fail_kind.is_empty() {
        run.fail_kind = allow_res.fail_kind.clone();
        run.fail_hint = fail_human(
            "allow",
            &allow_res.fail_kind,
            &allow_res.fail_detail,
            allow_res.attempts,
            &run.routes_tried,
        );
    }
    let kv = parse_kv_first(&ctx.cloud_status());
    run.prev_ok = kv_get(&kv, "last_success");
    run.prev_success_ts = kv_get(&kv, "last_success_ts");
    // 数量陡降护栏（block/allow/通配）。
    let guard_on = parse_digits(&ctx.cfg_get("RULE_DROP_GUARD")).unwrap_or(1);
    let guard_pct = parse_digits(&ctx.cfg_get("RULE_DROP_GUARD_PCT")).unwrap_or(30);
    let guard_min = parse_digits(&ctx.cfg_get("RULE_DROP_GUARD_MIN")).unwrap_or(1000);
    if guard_on == 1 && !force {
        let prev_disk = if sh.fp.cloud_block_n > 0 { sh.fp.cloud_block_n } else { count_domains(&ctx.listdir.join("blocklist.txt")) };
        if prev_disk > 0 {
            let mut floor = prev_disk * (100 - guard_pct) / 100;
            if floor < guard_min {
                floor = guard_min;
            }
            if block_res.ok && run.block_n > 0 && run.block_n < floor {
                run.guard_blocked = 1;
                run.guard_reason = format!(
                    "block rules dropped {prev_disk} -> {} (floor {floor}, guard {guard_pct}%)",
                    run.block_n
                );
            }
        }
        if run.guard_blocked != 1 {
            let prev_allow = if sh.fp.cloud_allow_n > 0 { sh.fp.cloud_allow_n } else { count_domains(&ctx.listdir.join("whitelist.txt")) };
            if allow_res.ok && run.allow_n >= 10 && prev_allow > 200 && run.allow_n * 2 < prev_allow
            {
                run.guard_blocked = 1;
                run.guard_reason = format!(
                    "allow rules dropped {prev_allow} -> {} (guard 50%)",
                    run.allow_n
                );
            }
        }
        if run.guard_blocked != 1 {
            let prev_wb = if sh.fp.cloud_block_wild > 0 { sh.fp.cloud_block_wild } else { count_domains(&ctx.listdir.join("block_wildcard.txt")) };
            let prev_wa = if sh.fp.cloud_allow_wild > 0 { sh.fp.cloud_allow_wild } else { count_domains(&ctx.listdir.join("allow_wildcard.txt")) };
            if (block_res.ok && prev_wb > 100 && run.wild_block_n * 2 < prev_wb)
                || (allow_res.ok
                    && run.allow_n >= 10
                    && prev_wa > 100
                    && run.wild_allow_n * 2 < prev_wa)
            {
                run.guard_blocked = 1;
                run.guard_reason = format!(
                    "wildcard rules dropped block {prev_wb} -> {}, allow {prev_wa} -> {} (guard 50%)",
                    run.wild_block_n, run.wild_allow_n
                );
            }
        }
    }
    if run.guard_blocked == 1 {
        run.fail_kind = "guard".into();
        run.fail_hint = fail_human(
            "block",
            "guard",
            &format!("新名单条数骤降（{}）", run.guard_reason),
            block_res.attempts,
            &run.routes_tried,
        );
        run.doh = sync_doh_tables(&sh, &run.route.clone());
        let hint = run.fail_hint.clone();
        let reason = run.guard_reason.clone();
        run.write_status("fail", &format!("{hint}（{reason}）"));
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update result=fail: blocked by guard: {reason} (old lists kept) route={}",
                run.proxy_state
            ),
        );
        println!("error: {hint}");
        return 1;
    }
    // 云端本体计数（护栏口径、指纹缓存口径，不含自定义源）。
    let cloud_counts = (run.block_n, run.allow_n, run.wild_block_n, run.wild_allow_n);
    // 自定义规则源合并放在护栏之后：删大源不触发骤降护栏；
    // 拉取失败用上次缓存，删除后下次更新其规则自然消失。
    if block_res.ok && !custom_list.is_empty() {
        let (cstatus, cok, cfail) = apply_custom_sources(
            &sh,
            &run.route.clone(),
            &custom_list,
            &mut block_merged,
            &mut allow_merged,
            &mut block_wild_merged,
            &mut allow_wild_merged,
        );
        run.custom_total = custom_list.len() as i64;
        run.custom_ok = cok;
        run.custom_fail = cfail;
        run.src_status.push_str(&cstatus);
        run.block_n = block_merged.len() as i64;
        run.allow_n = allow_merged.len() as i64;
        run.wild_block_n = block_wild_merged.len() as i64;
        run.wild_allow_n = allow_wild_merged.len() as i64;
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update: custom sources total={} ok={} fail={} block={} allow={}",
                run.custom_total, cok, cfail, run.block_n, run.allow_n
            ),
        );
    }
    // 阈值与膨胀护栏；allow 单独失败沿用旧白名单记 partial。
    let mut fail_reason = String::new();
    if !force && (run.wild_block_n > 20000 || run.wild_allow_n > 20000 || run.allow_n > 50000) {
        run.fail_kind = "guard".into();
        run.fail_hint = format!(
            "新名单通配/放行条数异常膨胀（通配拦截 {}、通配放行 {}、放行 {}），已拦截落盘，旧名单保留；确认无误时用 update-rules --force 放行一次",
            run.wild_block_n, run.wild_allow_n, run.allow_n
        );
        fail_reason = run.fail_hint.clone();
    } else if run.block_n < 1000 {
        fail_reason = if run.fail_hint.is_empty() {
            format!(
                "拦截名单下载失败：只拿到 {} 条（不足 1000），旧名单保留",
                run.block_n
            )
        } else {
            run.fail_hint.clone()
        };
    } else if run.allow_n < 10 {
        run.allow_short = true;
        run.wild_allow_n = count_domains(&ctx.listdir.join("allow_wildcard.txt"));
        run.allow_kept_n = count_domains(&ctx.listdir.join("whitelist.txt"));
        if run.allow_kept_n < 10 {
            fail_reason = if run.fail_hint.is_empty() {
                format!(
                    "放行名单下载失败：只拿到 {} 条且旧放行名单只有 {} 条，旧名单保留",
                    run.allow_n, run.allow_kept_n
                )
            } else {
                run.fail_hint.clone()
            };
        }
    }
    if !fail_reason.is_empty() {
        run.doh = sync_doh_tables(&sh, &run.route.clone());
        run.write_status("fail", &fail_reason);
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update result=fail: {fail_reason} (old lists kept) route={}",
                run.proxy_state
            ),
        );
        println!("error: {fail_reason}");
        return 1;
    }
    // 落盘事务：四文件 staging 校验后统一 mv，任一步失败全量回滚。
    let old_sha = sha_body_16(&ctx.listdir.join("blocklist.txt"));
    sh.beat();
    let tx_files = [
        "blocklist.txt",
        "whitelist.txt",
        "block_wildcard.txt",
        "allow_wildcard.txt",
    ];
    let mut tx_had: Vec<&str> = Vec::new();
    let mut tx_bak_fail = "";
    for f in tx_files {
        let src = ctx.listdir.join(f);
        if src.exists() {
            let dst = tmpdir.join(format!("tx_{f}"));
            if std::fs::copy(&src, &dst).is_ok() && file_bytes(&dst) == file_bytes(&src) {
                tx_had.push(f);
            } else {
                tx_bak_fail = f;
            }
        }
    }
    if !tx_bak_fail.is_empty() {
        run.fail_kind = "local".into();
        run.fail_hint = format!("落盘前事务副本 {tx_bak_fail} 失败（空间/权限），旧名单保留未动");
        let hint = run.fail_hint.clone();
        run.write_status("fail", &hint);
        daemon_log(
            &ctx.data,
            &format!("cloud update result=fail: tx copy {tx_bak_fail} failed, old lists kept"),
        );
        println!("error: backup {tx_bak_fail} failed (old lists kept)");
        return 1;
    }
    let stage = |name: &str, body: &[u8]| -> bool {
        std::fs::write(
            ctx.listdir
                .join(format!("{name}.tmp.{}", std::process::id())),
            body,
        )
        .is_ok()
    };
    let head16 = |lines: &[String]| -> String {
        let mut s = String::new();
        for l in lines {
            s.push_str(l);
            s.push('\n');
            if s.len() >= 16777216 {
                break;
            }
        }
        head_bytes(&s, 16777216)
    };
    let mut tx_fail = String::new();
    let block_body = format!(
        "# 云端规则（update-rules 生成，勿手动改）\n# 更新时间：{}\n# 来源：rule_sources.txt（自建 ad-dns-AnAn，走 jsDelivr、网宿国内、中转）\n{}",
        run.now,
        head16(&block_merged)
    );
    if !stage("blocklist.txt", block_body.as_bytes()) {
        tx_fail = "stage blocklist failed".into();
    }
    if run.allow_short {
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update: allow source short (allow={} sources_fail={}) - whitelist.txt kept",
                run.allow_n, run.fail_n
            ),
        );
        let old = std::fs::read(ctx.listdir.join("whitelist.txt"))
            .unwrap_or_else(|_| "# 云端规则（update-rules 生成，勿手动改）\n".into());
        if !stage("whitelist.txt", &old) {
            tx_fail = "stage whitelist failed".into();
        }
    } else {
        let body = format!(
            "# 云端规则（update-rules 生成，勿手动改）\n# 更新时间：{}\n# 来源：rule_sources.txt（自建 ad-dns-AnAn 白名单，走 jsDelivr、网宿国内、中转）\n{}",
            run.now,
            head16(&allow_merged)
        );
        if !stage("whitelist.txt", body.as_bytes()) {
            tx_fail = "stage whitelist failed".into();
        }
    }
    let bw_body = format!(
        "# 云端通配符规则（update-rules 生成，勿手动改）\n# 更新时间：{}\n{}",
        run.now,
        head16(&block_wild_merged)
    );
    if !stage("block_wildcard.txt", bw_body.as_bytes()) {
        tx_fail = "stage block_wildcard failed".into();
    }
    if run.allow_short {
        let old = std::fs::read(ctx.listdir.join("allow_wildcard.txt"))
            .unwrap_or_else(|_| "# 云端通配符规则（update-rules 生成，勿手动改）\n".into());
        if !stage("allow_wildcard.txt", &old) {
            tx_fail = "stage allow_wildcard failed".into();
        }
    } else {
        let body = format!(
            "# 云端通配符规则（update-rules 生成，勿手动改）\n# 更新时间：{}\n{}",
            run.now,
            head16(&allow_wild_merged)
        );
        if !stage("allow_wildcard.txt", body.as_bytes()) {
            tx_fail = "stage allow_wildcard failed".into();
        }
    }
    if tx_fail.is_empty() {
        let tmp_of = |n: &str| ctx.listdir.join(format!("{n}.tmp.{}", std::process::id()));
        let tx_bn = count_domains(&tmp_of("blocklist.txt"));
        let tx_an = count_domains(&tmp_of("whitelist.txt"));
        let tx_bw = count_domains(&tmp_of("block_wildcard.txt"));
        let tx_aw = count_domains(&tmp_of("allow_wildcard.txt"));
        if tx_bn != run.block_n || tx_bn < 1000 {
            tx_fail = format!("stage verify failed (block={tx_bn} want={})", run.block_n);
        } else if !run.allow_short && tx_an != run.allow_n {
            tx_fail = format!("stage verify failed (allow={tx_an} want={})", run.allow_n);
        } else if tx_bw != run.wild_block_n || tx_aw != run.wild_allow_n {
            tx_fail = format!("stage verify failed (wild_block={tx_bw} wild_allow={tx_aw})");
        }
    }
    if !tx_fail.is_empty() {
        for f in tx_files {
            let _ =
                std::fs::remove_file(ctx.listdir.join(format!("{f}.tmp.{}", std::process::id())));
        }
        run.fail_kind = "local".into();
        run.fail_hint = format!("落盘失败（{tx_fail}），旧名单保留");
        let hint = run.fail_hint.clone();
        run.write_status("fail", &hint);
        println!("error: {tx_fail}");
        return 1;
    }
    sh.beat();
    for f in tx_files {
        let tmp = ctx.listdir.join(format!("{f}.tmp.{}", std::process::id()));
        if std::fs::rename(&tmp, ctx.listdir.join(f)).is_err() {
            tx_fail = format!("replace {f} failed");
            break;
        }
    }
    if tx_fail.is_empty() {
        let n = count_domains(&ctx.listdir.join("blocklist.txt"));
        if n < 1000 {
            tx_fail = format!("post-write verify failed (block={n})");
        }
    }
    if !tx_fail.is_empty() {
        for f in tx_files {
            if tx_had.contains(&f) {
                let rb = ctx
                    .listdir
                    .join(format!("{f}.rollback.{}", std::process::id()));
                if std::fs::copy(tmpdir.join(format!("tx_{f}")), &rb).is_ok() {
                    let _ = std::fs::rename(&rb, ctx.listdir.join(f));
                }
                let _ = std::fs::remove_file(&rb);
            } else {
                let _ = std::fs::remove_file(ctx.listdir.join(f));
            }
            let _ =
                std::fs::remove_file(ctx.listdir.join(format!("{f}.tmp.{}", std::process::id())));
        }
        run.fail_kind = "local".into();
        run.fail_hint = format!("落盘失败已回滚（{tx_fail}），旧名单保留");
        let hint = run.fail_hint.clone();
        run.write_status("fail", &hint);
        daemon_log(
            &ctx.data,
            &format!("cloud update result=fail: {tx_fail}, rolled back"),
        );
        println!("error: {tx_fail} (rolled back)");
        return 1;
    }
    let _ = std::fs::remove_file(ctx.data.join("run/counts.env"));
    let modver = kv_get(&prop, "version");
    write_atomic_pid(
        &ctx.data.join("run/rules_sync.state"),
        format!(
            "dirty={}\nreason={}\nsynced_at={}\nsynced_block={}\nmodule_version={modver}\n",
            if run.allow_short { 1 } else { 0 },
            if run.allow_short {
                "partial_allow"
            } else {
                "synced"
            },
            run.now,
            run.block_n
        )
        .as_bytes(),
    );
    // 本地 == 云端硬对账裁剪（REQUIRE_EXACT_SYNC 默认 1）。
    if ctx.cfg_get_or("REQUIRE_EXACT_SYNC", "1") == "1" {
        let mut cloud_exact: Vec<String> = block_merged
            .iter()
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        cloud_exact.sort();
        let disk_exact: HashSet<String> = read_lines(&ctx.listdir.join("blocklist.txt"))
            .into_iter()
            .filter(|l| {
                let t = l.trim_start_matches(|c: char| c.is_ascii_whitespace());
                !t.is_empty() && !t.starts_with('#')
            })
            .collect();
        let cloud_set: HashSet<&str> = cloud_exact.iter().map(|s| s.as_str()).collect();
        let extra = disk_exact
            .iter()
            .filter(|l| !cloud_set.contains(l.as_str()))
            .count();
        run.rules_pruned = extra as i64;
        if extra > 0 {
            let body = format!(
                "# 云端规则（update-rules 生成，勿手动改）\n# 更新时间：{}\n# 来源：rule_sources.txt（自建 ad-dns-AnAn，走 jsDelivr、网宿国内、中转）\n# 本次自动删除本地多余条目：{extra} 条（云端没有）\n{}",
                run.now,
                head16(&cloud_exact)
            );
            write_atomic_pid(&ctx.listdir.join("blocklist.txt"), body.as_bytes());
            daemon_log(
                &ctx.data,
                &format!("cloud update: pruned {extra} extra domain(s) not present upstream"),
            );
        }
    }
    let mut disk_after = count_domains(&ctx.listdir.join("blocklist.txt"));
    run.disk_after = Some(disk_after);
    if disk_after == run.block_n {
        run.rules_sync_ok = 1;
        run.rules_sync_reason = String::new();
    } else {
        run.rules_sync_ok = 0;
        run.rules_sync_reason = format!("local {disk_after} != cloud {} after write", run.block_n);
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update: post-write mismatch: local={disk_after} cloud={}",
                run.block_n
            ),
        );
    }
    let mut final_result = if run.allow_short { "partial" } else { "ok" };
    // 抖音电商保险丝（落盘后、判空前）：本 exe legacy ecom-guard
    // 子命令 self-exec，不再 spawn ecom-guard.sh。
    {
        let mut cmd = std::process::Command::new(self_exe(&ctx.moddir));
        cmd.arg("ecom-guard").arg(&ctx.listdir).arg(&ctx.data);
        cmd.env("NORA_MODDIR", &ctx.moddir)
            .env("NORA_DATA_DIR", &ctx.data)
            .env("NORA_ADBLOCK_DIR", &ctx.data)
            .env("NORA_LIST_DIR", &ctx.listdir);
        cmd.stdin(std::process::Stdio::null());
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(ctx.data.join("log/daemon.log"))
        {
            if let Ok(f2) = f.try_clone() {
                cmd.stdout(f).stderr(f2);
            }
        }
        let pre_block = disk_after;
        let pre_allow = count_domains(&ctx.listdir.join("whitelist.txt"));
        let rc = cmd.status().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
        disk_after = count_domains(&ctx.listdir.join("blocklist.txt"));
        run.ecom_block_delta = disk_after - pre_block;
        run.ecom_allow_delta = count_domains(&ctx.listdir.join("whitelist.txt")) - pre_allow;
        if run.rules_sync_ok == 1 {
            run.rules_sync_reason = format!(
                "落盘与云端一致(sync_ok为ecom前口径);磁盘差额=ecom-guard block{:+} allow{:+}",
                run.ecom_block_delta, run.ecom_allow_delta
            );
        }
        run.disk_after = Some(disk_after);
        daemon_log(
            &ctx.data,
            &format!("cloud update: ecom-guard rc={rc} disk_block={disk_after}"),
        );
    }
    let mut disk_bytes = file_bytes(&ctx.listdir.join("blocklist.txt"));
    if disk_bytes == 0 || disk_after == 0 {
        let tx = tmpdir.join("tx_blocklist.txt");
        if file_bytes(&tx) > 0 {
            let _ = std::fs::copy(&tx, ctx.listdir.join("blocklist.txt"));
            disk_bytes = file_bytes(&ctx.listdir.join("blocklist.txt"));
            disk_after = count_domains(&ctx.listdir.join("blocklist.txt"));
            run.disk_after = Some(disk_after);
            daemon_log(
                &ctx.data,
                &format!(
                    "cloud update: restored blocklist from tx copy (bytes={disk_bytes} lines={disk_after})"
                ),
            );
        }
    }
    if disk_bytes == 0 || disk_after == 0 {
        final_result = "fail";
        run.fail_kind = "local".into();
        run.fail_hint = "名单落盘后为空，已尝试恢复旧名单，检查数据目录空间与权限".into();
        daemon_log(
            &ctx.data,
            &format!(
                "cloud update: blocklist empty on disk (bytes={disk_bytes} lines={disk_after}), kept old lists"
            ),
        );
    }
    // 名单已落盘先发热重载 trigger，DoH 同步随后。
    let hot_off_early = file_bytes(&ctx.data.join("log/daemon.log")).max(0);
    reload_trigger(&ctx.data);
    run.doh = sync_doh_tables(&sh, &run.route.clone());
    if final_result != "fail" {
        let _ = std::fs::remove_file(ctx.data.join("run/.cloud_cleared"));
    }
    run.write_status(final_result, "");
    let disk_allow_n = count_domains(&ctx.listdir.join("whitelist.txt"));
    // 完整成功才提交指纹 + 解析缓存。
    if final_result == "ok"
        && block_res.ok
        && allow_res.ok
        && !block_res.sha.is_empty()
        && !allow_res.sha.is_empty()
    {
        let copies = [
            ("block_merged.txt", ".cloud_fp_block.txt"),
            ("block_wild_merged.txt", ".cloud_fp_block.wild"),
            ("allow_merged.txt", ".cloud_fp_allow.txt"),
            ("allow_wild_merged.txt", ".cloud_fp_allow.wild"),
        ];
        let mut all_ok = true;
        for (src, dst) in copies {
            let tmp = ctx.data.join(format!("run/{dst}.tmp.{}", std::process::id()));
            if std::fs::copy(tmpdir.join(src), &tmp).is_err() {
                all_ok = false;
            }
        }
        if all_ok {
            for (_, dst) in copies {
                let tmp = ctx.data.join(format!("run/{dst}.tmp.{}", std::process::id()));
                if std::fs::rename(&tmp, crate::paths::data_path(&ctx.data, dst)).is_err() {
                    all_ok = false;
                }
            }
        }
        if all_ok {
            let base_commit = if !inc_commit.is_empty() {
                inc_commit.clone()
            } else if !meta_commit.is_empty()
                && block_res.sha == meta_block_sha
                && (allow_res.sha == meta_allow_sha || allow_res.sha == meta_allow_raw_sha)
            {
                meta_commit.clone()
            } else {
                // 懒拉 meta 核对过的轮次：双 sha 与 meta 一致同样
                // 可作增量基线。
                sh.meta_commit_for(&block_res.sha, &allow_res.sha)
            };
            let fp_body = format!(
                "version_code={}\nblock_sha={}\nblock_n={}\nblock_nw={}\nallow_sha={}\nallow_n={}\nallow_nw={}\ndisk_stamp={}\ndisk_block={}\ndisk_allow={}\ndoh_sync={}\ndoh_n={}\ndoh_nets_sync={}\ndoh_nets_n={}\nbase_commit={base_commit}\ncloud_block_n={}\ncloud_allow_n={}\ncloud_block_wild={}\ncloud_allow_wild={}\ncustom_total={}\n",
                sh.mod_vc,
                block_res.sha, run.block_n, run.wild_block_n,
                allow_res.sha, run.allow_n, run.wild_allow_n,
                disk_stamp(&ctx), disk_after, disk_allow_n,
                run.doh.sync, run.doh.cloud_n, run.doh.nets_sync, run.doh.nets_cloud_n,
                cloud_counts.0, cloud_counts.1, cloud_counts.2, cloud_counts.3,
                run.custom_total
            );
            write_atomic_pid(&ctx.data.join("run/.cloud_fp"), fp_body.as_bytes());
        } else {
            for (_, dst) in copies {
                let _ = std::fs::remove_file(
                    ctx.data.join(format!("{dst}.tmp.{}", std::process::id())),
                );
            }
        }
    }
    sh.unlock();
    // 内容变了先热重载验证，验不过才 restart（总开关关着不拉起守护）。
    let new_sha = sha_body_16(&ctx.listdir.join("blocklist.txt"));
    if !old_sha.is_empty() && old_sha != new_sha {
        if ctx.cfg_get_or("ENABLED", "1") != "1" {
            daemon_log(
                &ctx.data,
                "cloud update: rules changed but ENABLED=0, daemon not restarted",
            );
        } else {
            let mut hot_ok = false;
            let mut hot_wait = 0i64;
            let (mut hot_rules, mut hot_wl) = (String::new(), String::new());
            let daemon_pid: i64 = read_lossy_or_empty(&ctx.data.join("run/daemon.pid"))
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if daemon_pid > 0 && pid_alive(daemon_pid) && sh.left() >= 25 { // r194 ack 等待见下
                let mut hot_off = hot_off_early;
                if hot_off <= 0 {
                    hot_off = file_bytes(&ctx.data.join("log/daemon.log")).max(0);
                }
                reload_trigger(&ctx.data);
                daemon_log(
                    &ctx.data,
                    &format!(
                        "cloud update: rules changed ({old_sha} -> {new_sha}), reload.trigger sent, verifying hot reload rules={disk_after} whitelist={disk_allow_n}"
                    ),
                );
                while hot_wait < 90 { // r194: maint 被 apply 占时 20s 不够, 等 ack 90s
                    std::thread::sleep(Duration::from_secs(1));
                    hot_wait += 1;
                    sh.beat();
                    if !pid_alive(daemon_pid) {
                        break;
                    }
                    // r194: reload.ack 新鲜即热重载已消费
                    if let Ok(m) = std::fs::metadata(ctx.data.join("run/reload.ack")) {
                        if m.modified().map(|x| x.elapsed().map(|e| e.as_secs() < 120).unwrap_or(false)).unwrap_or(false) {
                            let ack = read_lossy_or_empty(&ctx.data.join("run/reload.ack"));
                            if ack.contains(&format!("rules={disk_after}"))
                                || ack.contains(&format!("rules={}", run.block_n))
                            {
                                hot_ok = true;
                                break;
                            }
                        }
                    }
                    let sz = file_bytes(&ctx.data.join("log/daemon.log"));
                    if sz < hot_off {
                        hot_off = 0;
                    }
                    let seg = std::fs::read(ctx.data.join("log/daemon.log"))
                        .map(|b| {
                            let start = (hot_off as usize).min(b.len());
                            String::from_utf8_lossy(&b[start..]).into_owned()
                        })
                        .unwrap_or_default();
                    let Some(line) = seg.lines().filter(|l| l.contains("lists reloaded:")).last()
                    else {
                        continue;
                    };
                    let extract = |key: &str| -> String {
                        line.split(key)
                            .nth(1)
                            .map(|rest| {
                                rest.chars()
                                    .take_while(|c| c.is_ascii_digit())
                                    .collect::<String>()
                            })
                            .unwrap_or_default()
                    };
                    hot_rules = extract("rules=");
                    hot_wl = extract("whitelist=");
                    if (hot_rules == disk_after.to_string() || hot_rules == run.block_n.to_string())
                        && (hot_wl == disk_allow_n.to_string() || hot_wl == run.allow_n.to_string())
                    {
                        hot_ok = true;
                        break;
                    }
                }
            }
            if hot_ok {
                daemon_log(
                    &ctx.data,
                    &format!(
                        "cloud update: hot reload verified after {hot_wait}s (rules={hot_rules} whitelist={hot_wl}), daemon not restarted"
                    ),
                );
                if ctx.cfg_get("IPBLK_MODE") == "2" {
                    let exe = crate::util::self_exe_string(&(ctx.moddir.join("nora-adblockd")));
                    spawn_detached(&ctx, &[exe, "mode-converge".into(), "2".into()]);
                }
            } else if old_sha == "e3b0c44298fc1c14" {
                // r136: 旧名单为空 (首下/重装) 守护要么没起要么维护线程
                // 未起, 热重载无从验证; 只发 trigger, 不 spawn restart
                // 与 ensure-all 并发清链抢锁 (diag 1619 空窗 2 分钟)。
                reload_trigger(&ctx.data);
                daemon_log(
                    &ctx.data,
                    "cloud update: first lists arrived, reload.trigger sent (no restart spawn)",
                );
            } else if daemon_pid > 0 && pid_alive(daemon_pid) {
                // r194: 守护活着就不 restart。名单已落盘+trigger
                // 在, maint 空下来自会消费; restart 只造强杀空窗
                // (诊断2311 截图守护未运行/队列0)。
                reload_trigger(&ctx.data);
                daemon_log(
                    &ctx.data,
                    "cloud update: hot reload not verified in 90s but daemon alive — not restarting, trigger left for maintenance tick",
                );
            } else {
                daemon_log(
                    &ctx.data,
                    &format!(
                        "cloud update: rules changed ({old_sha} -> {new_sha}), hot reload not verified, restarting daemon to reload"
                    ),
                );
                spawn_detached(
                    &ctx,
                    &[
                        ctx.moddir.join("nora-adblockd").to_string_lossy().into_owned(),
                        "restart".into(),
                    ],
                );
            }
        }
    }
    daemon_log(
        &ctx.data,
        &format!(
            "cloud update result={final_result}: block={} allow={} wild_block={} wild_allow={} disk_block={disk_after} disk_allow={disk_allow_n} allow_short={} pruned={} sync_ok={} sources_ok={} sources_fail={} parse=[{parse_summary}] route={}",
            run.block_n,
            run.allow_n,
            run.wild_block_n,
            run.wild_allow_n,
            run.allow_short as i64,
            run.rules_pruned,
            run.rules_sync_ok,
            run.ok_n,
            run.fail_n,
            run.proxy_state
        ),
    );
    sh.unlock();
    if final_result == "fail" {
        println!(
            "error: {} block={} allow={}",
            if run.fail_hint.is_empty() {
                "cloud update failed"
            } else {
                &run.fail_hint
            },
            run.block_n,
            run.allow_n
        );
        1
    } else if final_result == "partial" {
        println!(
            "partial block={} allow={} wild_block={} wild_allow={} signature=unsigned",
            run.block_n, run.allow_kept_n, run.wild_block_n, run.wild_allow_n
        );
        0
    } else {
        println!(
            "ok block={} allow={} wild_block={} wild_allow={} signature=unsigned",
            run.block_n, run.allow_n, run.wild_block_n, run.wild_allow_n
        );
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_builtin_fetch_errors() {
        let k = |route: &str, e: &str| classify_fetch_error(route, e, 20).0;
        assert_eq!(k("direct", "dns all upstreams failed host=x: timeout"), "dns");
        assert_eq!(k("direct", "response exceeds 8388608 byte cap"), "too_big");
        assert_eq!(k("direct", "response exceeds 8388608 byte cap (decompressed gzip)"), "too_big");
        assert_eq!(k("proxy", "dial tcp 127.0.0.1:7890 egress=x: Connection refused (os error 111)"), "proxy");
        assert_eq!(k("proxy", "proxy CONNECT status 502"), "proxy");
        assert_eq!(k("direct", "dial tcp 1.2.3.4:443 egress=x: Connection refused (os error 111)"), "network");
        assert_eq!(k("direct", "invalid peer certificate: Expired"), "tls");
        assert_eq!(k("direct", "body timeout"), "timeout");
        assert_eq!(k("direct", "timeout (would block)"), "timeout");
        assert_eq!(k("direct", "unexpected EOF in chunked body"), "truncated");
        assert_eq!(k("direct", "gzip decompress failed: crc/size mismatch"), "truncated");
        assert_eq!(k("direct", "too many redirects"), "http");
        assert_eq!(k("direct", "redirect downgrade blocked"), "http");
        assert_eq!(k("direct", "bad url"), "config");
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(&sha256_hex(&vec![b'a'; 1000000])[..16], "cdc76e5c9914fb92");
    }
    #[test]
    fn url_transforms() {
        let u = "https://cdn.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/blacklist.txt";
        assert_eq!(
            fallback_url(u),
            "https://raw.githubusercontent.com/ZhangAnAn0106/ad-dns-AnAn/main/blacklist.txt"
        );
        assert_eq!(
            relay_url(u),
            "https://rules.1006.ccwu.cc/rules/blacklist.txt"
        );
        assert_eq!(
            api_url(u),
            "https://api.github.com/repos/ZhangAnAn0106/ad-dns-AnAn/contents/blacklist.txt?ref=main"
        );
        assert_eq!(
            cdn_url("quantil.jsdelivr.net", u),
            "https://quantil.jsdelivr.net/gh/ZhangAnAn0106/ad-dns-AnAn@main/blacklist.txt"
        );
        assert_eq!(
            relay_url("https://cdn.jsdelivr.net/gh/o/r@main/doh.txt"),
            ""
        );
        assert_eq!(fallback_url("https://example.com/x.txt"), "");
        assert_eq!(bust_url(u, 123), format!("{u}?v=123"));
        assert_eq!(
            bust_url("https://x/y?ref=main", 123),
            "https://x/y?ref=main&v=123"
        );
    }
    #[test]
    fn candidates_derived_and_dedup() {
        let view = vec![
            "block https://cdn.jsdelivr.net/gh/o/r@main/blacklist.txt".to_string(),
            "mirror block https://rules.1006.ccwu.cc/rules/blacklist.txt relay".to_string(),
            "allow https://cdn.jsdelivr.net/gh/o/r@main/whitelist.txt".to_string(),
        ];
        let cands = build_candidates(&view, "block", &orig_url(&view, "block"));
        let names: Vec<&str> = cands.iter().map(|c| c.name.as_str()).collect();
        // 只留三线路：primary + relay(视图) + 派生 quantil，relay 去重
        assert_eq!(names, ["primary", "relay", "quantil"]);
        assert_eq!(cands.iter().filter(|c| c.name == "relay").count(), 1);
        // 旧 rule_sources 残留的取消线路一律过滤，只留三条。
        let old = vec![
            "block https://cdn.jsdelivr.net/gh/o/r@main/blacklist.txt".to_string(),
            "mirror block https://0106.us.ci/blacklist.txt cloudflare".to_string(),
            "mirror block https://raw.githubusercontent.com/o/r/main/blacklist.txt raw".to_string(),
            "mirror block https://fastly.jsdelivr.net/gh/o/r@main/blacklist.txt fastly".to_string(),
            "mirror block https://gcore.jsdelivr.net/gh/o/r@main/blacklist.txt gcore".to_string(),
            "mirror block https://api.github.com/repos/o/r/contents/blacklist.txt?ref=main api".to_string(),
            "mirror block https://quantil.jsdelivr.net/gh/o/r@main/blacklist.txt quantil".to_string(),
            "mirror block https://rules.1006.ccwu.cc/rules/blacklist.txt relay".to_string(),
        ];
        let cands = build_candidates(&old, "block", &orig_url(&old, "block"));
        let names: Vec<&str> = cands.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["primary", "quantil", "relay"]);
        let entries = probe_entries(&old);
        let pnames: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(pnames, ["primary", "quantil", "relay"]);
    }
    #[test]
    fn ordering_penalty_sticky_auth() {
        let cands = vec![
            Cand {
                name: "primary".into(),
                url: "https://a/1".into(),
            },
            Cand {
                name: "relay".into(),
                url: "https://a/2".into(),
            },
            Cand {
                name: "raw".into(),
                url: "https://a/3".into(),
            },
        ];
        let mut ms = HashMap::new();
        ms.insert("primary".to_string(), 100);
        ms.insert("relay".to_string(), 200);
        ms.insert("raw".to_string(), 50);
        // 直连惩罚 relay+300 raw+2000；权威 relay 与最快 primary 差 100 ≤1000 置顶
        let o = order_by_ms(&cands, &ms, "direct", "", "");
        assert_eq!(o[0].name, "relay");
        // 手动源置顶且不做权威重排
        let o = order_by_ms(&cands, &ms, "direct", "raw", "");
        assert_eq!(o[0].name, "raw");
        // 全灭时权威置顶
        let mut dead = HashMap::new();
        for n in ["primary", "relay", "raw"] {
            dead.insert(n.to_string(), 999999);
        }
        let o = order_by_ms(&cands, &dead, "direct", "", "");
        assert_eq!(o[0].name, "relay");
        // 粘性 -600：primary 上次成功压过更快的 quantil
        let cands2 = vec![
            Cand {
                name: "primary".into(),
                url: "https://a/1".into(),
            },
            Cand {
                name: "quantil".into(),
                url: "https://a/2".into(),
            },
        ];
        let mut ms2 = HashMap::new();
        ms2.insert("primary".to_string(), 500);
        ms2.insert("quantil".to_string(), 100);
        let o = order_by_ms(&cands2, &ms2, "direct", "", "primary");
        assert_eq!(o[0].name, "primary");
    }
    #[test]
    fn ordering_trio_fixed_no_probe() {
        // 取消测速/手动选择：固定 primary -> quantil -> relay。
        let cands: Vec<Cand> = ["relay", "quantil", "primary"]
            .iter()
            .map(|n| Cand { name: n.to_string(), url: format!("https://a/{n}") })
            .collect();
        let o = fixed_order(&cands);
        let order: Vec<&str> = o.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(order, ["primary", "quantil", "relay"]);
    }
    #[test]
    fn meta_sha_matching() {
        let meta = MetaSha {
            commit: "a".repeat(40),
            block_sha: "0123456789abcdef".into(),
            allow_sha: "aaaaaaaaaaaaaaaa".into(),
            allow_raw_sha: "bbbbbbbbbbbbbbbb".into(),
        };
        assert!(meta_sha_matches("block", "0123456789abcdef", &meta));
        assert!(!meta_sha_matches("block", "aaaaaaaaaaaaaaaa", &meta));
        assert!(meta_sha_matches("allow", "aaaaaaaaaaaaaaaa", &meta));
        assert!(meta_sha_matches("allow", "bbbbbbbbbbbbbbbb", &meta));
        assert!(!meta_sha_matches("allow", "0123456789abcdef", &meta));
        assert!(!meta_sha_matches("block", "", &meta));
        assert!(!meta_sha_matches(
            "block",
            "0123456789abcdef",
            &MetaSha::default()
        ));
    }
    #[test]
    fn probe_entries_and_list() {
        let view = vec![
            "block https://cdn.example.com/blacklist.txt".to_string(),
            "allow https://cdn.example.com/whitelist.txt".to_string(),
            "mirror allow https://relay.example.com/whitelist.txt relay".to_string(),
            "mirror block https://relay.example.com/blacklist.txt relay".to_string(),
            "mirror block https://bad.example.com/x.txt bad;name".to_string(),
        ];
        let entries = probe_entries(&view);
        assert_eq!(entries.len(), 4);
        let list = probe_list(&entries);
        // relay 用 block 地址（block 优先），顺序 primary 在前
        assert_eq!(
            list,
            [
                (
                    "primary".to_string(),
                    "https://cdn.example.com/blacklist.txt".to_string()
                ),
                (
                    "relay".to_string(),
                    "https://relay.example.com/blacklist.txt".to_string()
                ),
            ]
        );
    }
    #[test]
    fn progress_agg() {
        let mut b = HashMap::new();
        b.insert("got".into(), "300".into());
        b.insert("total".into(), "1000".into());
        b.insert("speed_bps".into(), "50".into());
        b.insert("source".into(), "relay".into());
        b.insert("route".into(), "direct".into());
        let mut a = HashMap::new();
        a.insert("got".into(), "100".into());
        a.insert("total".into(), "200".into());
        a.insert("speed_bps".into(), "10".into());
        a.insert("route".into(), "direct".into());
        let out = progress_aggregate(Some(&b), Some(&a), Some("phase=download\n"));
        assert!(out.contains("got=400"));
        assert!(out.contains("total=1200"));
        assert!(out.contains("pct=33"));
        assert!(out.contains("source=relay"));
        // done 时原样回主进度
        let main = "phase=done\npct=100\ngot=0\ntotal=0\n";
        assert_eq!(progress_aggregate(Some(&b), None, Some(main)), main);
        // 无任何文件 idle
        assert!(progress_aggregate(None, None, None).contains("phase=idle"));
        // got 超 total pct 封顶 99
        b.insert("got".into(), "99999".into());
        assert!(progress_aggregate(Some(&b), None, None).contains("pct=99"));
    }
    #[test]
    fn wild_filter_guard() {
        let lines = vec![
            "ads*.example.com".to_string(),
            "*snssdk*".to_string(),
            "!*gifshow.com*".to_string(),
            "*.com".to_string(),
            "tracker*.example.net".to_string(),
        ];
        let (kept, dropped) = filter_wild(&lines);
        assert_eq!(kept, ["ads*.example.com", "tracker*.example.net"]);
        assert_eq!(dropped, 3);
        assert!(glob_match("*snssdk*", "x.snssdk.com"));
        assert!(!glob_match("ads*.example.com", "example.com"));
    }
    #[test]
    fn doh_validators() {
        let clean = doh_clean("# c\nDNS.Example.COM\nbad_domain\nnodot\ndns.example.com\n");
        assert_eq!(clean, ["dns.example.com"]);
        let nets = doh_nets_clean(
            "4 8.8.8.8/32\n4 192.168.1.1/32\n4 1.1.1.1/16\n6 2606:4700:4700::1111/128\n6 fe80::1/64\n6 ::1/128\n",
        );
        assert_eq!(nets, ["4 8.8.8.8/32", "6 2606:4700:4700::1111/128"]);
    }
    #[test]
    fn diff_merge() {
        let cache = vec!["a.com".into(), "b.com".into(), "c.com".into()];
        let plus = vec!["b.com".into(), "d.com".into()];
        let minus = vec!["a.com".into()];
        assert_eq!(
            merge_diff(&cache, &plus, &minus),
            ["b.com", "c.com", "d.com"]
        );
        let (plus, minus) = diff_section(
            "#nora-diff v1\ncommit=x\n[block]\n+new.com\n-old.com\n[allow]\n+ok.com\n",
            "block",
        );
        assert_eq!(plus, ["new.com"]);
        assert_eq!(minus, ["old.com"]);
    }
    #[test]
    fn custom_sources_validate() {
        assert!(valid_custom_url("https://example.com/list.txt"));
        assert!(valid_custom_url("https://cdn.jsdelivr.net/gh/o/r@main/x.txt"));
        assert!(!valid_custom_url("http://example.com/list.txt"));
        assert!(!valid_custom_url("https://user@example.com/list.txt"));
        assert!(!valid_custom_url("https://example/list.txt"));
        assert!(!valid_custom_url("https://example.com/a b.txt"));
        assert_eq!(
            b64_decode("aHR0cHM6Ly9leGFtcGxlLmNvbS9saXN0LnR4dA==").as_deref(),
            Some("https://example.com/list.txt")
        );
        assert_eq!(b64_decode("!!!"), None);
    }
    #[test]
    fn pref_and_fail_human() {
        assert!(valid_pref(""));
        assert!(valid_pref("relay"));
        assert!(valid_pref("https://example.com/list.txt"));
        assert!(!valid_pref("https://example.com/a;b"));
        assert!(!valid_pref("a b"));
        assert!(!valid_pref("http://example.com/x"));
        let h = fail_human("block", "guard", "x", 3, "direct proxy");
        assert!(h.contains("旧名单保留"));
        assert!(h.contains("--force"));
        let h = fail_human("block", "timeout", "x", 3, "direct proxy");
        assert!(h.contains("直连+代理"));
    }
}
