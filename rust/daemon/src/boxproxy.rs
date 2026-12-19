//! BoxProxy core detection, port of Go boxproxy.go.
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const BOX_PROXY_STATE_FILE: &str = "run/boxproxy.state";
const BOX_PID_FILE: &str = "/data/adb/box/run/box.pid";
const BOX_BIN_PREFIX: &str = "/data/adb/box/bin/";
const PROC_ROOT: &str = "/proc";
const BOX_APP_CORE_MARKER: &str = "com.boxproxy.box/files/box/";

fn pid_file_running() -> bool {
    let Ok(b) = std::fs::read(BOX_PID_FILE) else { return false };
    let Ok(pid) = String::from_utf8_lossy(&b).trim().parse::<i32>() else { return false };
    if pid <= 0 {
        return false;
    }
    let Ok(cmdline) = std::fs::read(format!("{PROC_ROOT}/{pid}/cmdline")) else { return false };
    let argv0 = cmdline.split(|c| *c == 0).next().unwrap_or(&[]);
    String::from_utf8_lossy(argv0).starts_with(BOX_BIN_PREFIX)
}

fn is_shell_name(name: &str) -> bool {
    matches!(name, "grep" | "sh" | "bash" | "mksh" | "toybox" | "busybox")
}

fn proc_exe_base(proc_dir: &Path) -> String {
    match std::fs::read_link(proc_dir.join("exe")) {
        Ok(t) => {
            let s = t.to_string_lossy().to_string();
            let s = s.strip_suffix(" (deleted)").unwrap_or(&s).to_string();
            crate::util::basename(&s).to_string()
        }
        Err(_) => String::new(),
    }
}

fn box_app_core_process_ok(proc_dir: &Path) -> bool {
    let Ok(b) = std::fs::read(proc_dir.join("status")) else { return false };
    let mut root = false;
    for line in String::from_utf8_lossy(&b).lines() {
        if !line.starts_with("Uid:") {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        root = f.len() >= 3 && f[1] == "0" && f[2] == "0";
        break;
    }
    if !root {
        return false;
    }
    !is_shell_name(&proc_exe_base(proc_dir))
}

fn proc_starttime(proc_dir: &Path) -> String {
    let Ok(b) = std::fs::read(proc_dir.join("stat")) else { return String::new() };
    let s = String::from_utf8_lossy(&b);
    let Some(i) = s.rfind(')') else { return String::new() };
    let f: Vec<&str> = s[i + 1..].split_whitespace().collect();
    if f.len() <= 19 {
        return String::new();
    }
    f[19].to_string()
}

fn box_app_core_pid_ok(proc_dir: &Path) -> bool {
    let Ok(b) = std::fs::read(proc_dir.join("cmdline")) else { return false };
    let argv0 = b.split(|c| *c == 0).next().unwrap_or(&[]);
    if is_shell_name(crate::util::basename(&String::from_utf8_lossy(argv0))) {
        return false;
    }
    b.windows(BOX_APP_CORE_MARKER.len()).any(|w| w == BOX_APP_CORE_MARKER.as_bytes())
        && box_app_core_process_ok(proc_dir)
}

static BOX_CORE_CACHE: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));

fn box_app_core_running() -> bool {
    let (cached_pid, cached_start) = BOX_CORE_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !cached_pid.is_empty() {
        let proc_dir = PathBuf::from(format!("{PROC_ROOT}/{cached_pid}"));
        if box_app_core_pid_ok(&proc_dir)
            && (cached_start.is_empty() || proc_starttime(&proc_dir) == cached_start)
        {
            return true;
        }
    }
    let Ok(entries) = std::fs::read_dir(PROC_ROOT) else { return false };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.is_empty() || !name.as_bytes()[0].is_ascii_digit() {
            continue;
        }
        let proc_dir = PathBuf::from(format!("{PROC_ROOT}/{name}"));
        if box_app_core_pid_ok(&proc_dir) {
            let start = proc_starttime(&proc_dir);
            *BOX_CORE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = (name, start);
            return true;
        }
    }
    *BOX_CORE_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = (String::new(), String::new());
    false
}

pub fn detect_box_proxy_detail() -> (bool, &'static str) {
    if pid_file_running() {
        return (true, "box.pid");
    }
    if box_app_core_running() {
        return (true, "app-core");
    }
    if Path::new(BOX_PID_FILE).exists() {
        return (false, "box.pid-stale");
    }
    if Path::new("/data/adb/box").exists() {
        return (false, "core-stopped");
    }
    (false, "no-core")
}

pub fn box_proxy_word(present: bool) -> &'static str {
    if present { "present" } else { "absent" }
}
pub fn exemptions_word(present: bool) -> &'static str {
    if present { "on" } else { "off" }
}

#[allow(dead_code)] // 状态文件兼容口，panel/install 各有读法
pub fn write_box_proxy_state(dir: &Path, present: bool) {
    let content = format!(
        "boxproxy={}\nexemptions={}\nchecked={}\n",
        box_proxy_word(present),
        exemptions_word(present),
        crate::tz::format_local(crate::sys::now_unix())
    );
    let path = dir.join(BOX_PROXY_STATE_FILE);
    crate::paths::ensure_parent(&path);
    let _ = std::fs::write(path, content);
}

pub fn read_box_proxy_state(dir: &Path) -> (bool, bool) {
    let Ok(b) = std::fs::read(dir.join(BOX_PROXY_STATE_FILE)) else {
        return (false, false);
    };
    for line in String::from_utf8_lossy(&b).lines() {
        if let Some(v) = line.strip_prefix("boxproxy=") {
            return (v.trim() == "present", true);
        }
    }
    (false, false)
}

// ================= r154: 豁免三认 + Box 模式识别（TPROXY 等） =================
// 三认口径（全仓唯一判定，install/daemon/panel/ipblk 共用本模块）：
//   1) 进程在跑：detect_box_proxy_detail（box.pid 验活+cmdline 前缀，
//      或 app 核心 root uid/euid + exe 非 shell + cmdline 含核心路径）
//   2) uid：PROXY_UIDS + PROXY_PACKAGES 经 packages.list 实时解析
//      （config::exempt_uid_set，含数据目录 owner 兜底），uid 变
//      slow_tick 检出并重挂链 + 触发 ipblk sync
//   3) mark：PROXY_MARKS + 探测到的安全 TPROXY mark（effective_marks）
// 豁免只在 1) 成立时启用（uid/mark 规则随 present 开关），Box 不在
// 时同 mark 的其它代理不白嫖豁免；present 立即开、absent 连续
// BP_ABSENT_SAMPLES 次确认后关（daemon 现有迟滞，防重启间隙抖动）。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyMode {
    Absent,
    /// 核心在跑但无 iptables 劫持特征（疑 eBPF/cgroup，未证实不冒认）
    Unknown,
    Tproxy,
    /// 核心不在但 TPROXY 链/路由残留（仍可能劫持，链序仍要守）
    TproxyStale,
    Redirect,
    Tun,
}

impl ProxyMode {
    pub fn word(&self) -> &'static str {
        match self {
            ProxyMode::Absent => "absent",
            ProxyMode::Unknown => "unknown",
            ProxyMode::Tproxy => "tproxy",
            ProxyMode::TproxyStale => "tproxy-stale",
            ProxyMode::Redirect => "redirect",
            ProxyMode::Tun => "tun",
        }
    }
    #[allow(dead_code)]
    pub fn from_word(s: &str) -> ProxyMode {
        match s {
            "tproxy" => ProxyMode::Tproxy,
            "tproxy-stale" => ProxyMode::TproxyStale,
            "redirect" => ProxyMode::Redirect,
            "tun" => ProxyMode::Tun,
            "unknown" => ProxyMode::Unknown,
            _ => ProxyMode::Absent,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ModeInfo {
    pub mode: ProxyMode,
    /// --tproxy-mark 解析出的 mark 值（未过滤安全性）
    pub tproxy_marks: Vec<u32>,
    pub tproxy_ports: Vec<u16>,
    /// ip rule fwmark 命中的路由表号
    pub route_tables: Vec<String>,
    /// 短证据串（空格分隔 token，进 state/status/diag）
    pub evidence: String,
}

impl Default for ProxyMode {
    fn default() -> Self {
        ProxyMode::Absent
    }
}

/// mark 数值解析：十进制 / 0x 十六进制，可带 /mask（取 mark 部分）。
pub fn parse_mark_value(s: &str) -> Option<u32> {
    let v = s.split('/').next()?.trim();
    if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        v.parse::<u32>().ok()
    }
}

fn parse_mark_mask(s: &str) -> Option<(u32, u32)> {
    let mut it = s.splitn(2, '/');
    let v = parse_mark_value(it.next()?)?;
    let m = match it.next() {
        Some(ms) => parse_mark_value(ms)?,
        None => 0xffff_ffff,
    };
    Some((v, m))
}

/// 本模块自有 mark 位：SELF 0x4e500000、connmark 魔数高字节 0x4e52、
/// app allow/block 0x00a00000、net bypass 低位 0x51b0。探测到的
/// TPROXY mark 与这些位重叠 = 撞 mark，绝不自动加入豁免（会把
/// 自家/应用标记的包误放行），只报 collision。
pub const OWN_MARK_BITS: u32 = 0x00a0_0000; // app allow/block 位
pub fn mark_collision_reason(m: u32) -> Option<&'static str> {
    if m == 0 {
        return Some("zero");
    }
    // connmark 魔数 0x4e52xxxx / SELF 0x4e500000 本体：探测 mark
    // 与之重合会把自家标记语义搅乱。注意单比特与 SELF 重叠
    // （如 0x4000000/0x2000000）不算撞：SELF 规则是全位匹配，
    // TPROXY 单比特包不会误命中，自家包命中 TPROXY 豁免也无害。
    if m & 0xffff_0000 == 0x4e52_0000 || m == 0x4e50_0000 {
        return Some("nora-connmark-magic");
    }
    if m & OWN_MARK_BITS != 0 {
        return Some("nora-own-bits");
    }
    // Android netd fwmark 低 20 位（netId/显式选择/权限）：按 m/m
    // 匹配会误伤海量系统包，不自动豁免。
    if m & 0x000f_ffff != 0 {
        return Some("netd-low20");
    }
    None
}
pub fn mark_safe_to_exempt(m: u32) -> bool {
    mark_collision_reason(m).is_none()
}

/// 有效豁免 mark 集 = 配置 PROXY_MARKS（用户显式配置，照单全收）
/// + 探测 TPROXY mark 中安全且未被已有 mark 覆盖的（已有 e 满足
/// d & e == e 时，带 d 的包已命中 e/e 规则，无需再加）。上限 8。
pub fn effective_marks(cfg_marks: &[u32], detected: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    // 配置 mark 原样保留（0x3000000 虽被 0x1000000 覆盖，链面/
    // 状态口径与配置一致，不擅自删）；探测 mark 才做覆盖去重。
    for m in cfg_marks.iter().copied() {
        if m != 0 && out.len() < 8 && !out.contains(&m) {
            out.push(m);
        }
    }
    for m in detected.iter().copied() {
        if m == 0 || out.len() >= 8 || !mark_safe_to_exempt(m) {
            continue;
        }
        if out.iter().any(|e| m & e == *e) {
            continue;
        }
        out.push(m);
    }
    out
}

fn chain_name_boxlike(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    if u.starts_with("NORA_") {
        return false;
    }
    ["BOX", "MIHOMO", "SING", "CLASH", "PROXY", "TPROXY"]
        .iter()
        .any(|k| u.contains(k))
}

/// 纯分类：iptables -S 文本（mangle/nat 的 OUTPUT/PREROUTING 拼接）
/// + ip rule + ip route 文本 + 核心是否在跑。无外部命令，可单测。
pub fn classify_proxy_mode(
    present: bool,
    ipt_text: &str,
    ip_rule_text: &str,
    route_text: &str,
    cfg_marks: &[u32],
) -> ModeInfo {
    let mut info = ModeInfo::default();
    let mut ev: Vec<String> = Vec::new();
    let mut has_tproxy_target = false;
    let mut has_redirect_box = false;
    for line in ipt_text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 || f[0] != "-A" {
            continue;
        }
        let chain = f[1];
        for i in 0..f.len() {
            match f[i] {
                "-j" if i + 1 < f.len() => {
                    let tgt = f[i + 1];
                    if tgt == "TPROXY" {
                        has_tproxy_target = true;
                    } else if tgt == "REDIRECT" && chain_name_boxlike(chain) {
                        has_redirect_box = true;
                    }
                }
                "--tproxy-mark" if i + 1 < f.len() => {
                    if let Some(m) = parse_mark_value(f[i + 1]) {
                        if !info.tproxy_marks.contains(&m) {
                            info.tproxy_marks.push(m);
                        }
                    }
                }
                "--on-port" if i + 1 < f.len() => {
                    if let Ok(p) = f[i + 1].parse::<u16>() {
                        if !info.tproxy_ports.contains(&p) {
                            info.tproxy_ports.push(p);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // ip rule: fwmark X/Y lookup TABLE，且 X 与 cfg/tproxy mark 相关
    let known_marks: Vec<u32> = cfg_marks
        .iter()
        .copied()
        .chain(info.tproxy_marks.iter().copied())
        .collect();
    for line in ip_rule_text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let mut fw: Option<(u32, u32)> = None;
        let mut table = String::new();
        for i in 0..f.len() {
            if f[i] == "fwmark" && i + 1 < f.len() {
                fw = parse_mark_mask(f[i + 1]);
            }
            if f[i] == "lookup" && i + 1 < f.len() {
                table = f[i + 1].to_string();
            }
        }
        if let (Some((v, mask)), false) = (fw, table.is_empty()) {
            let related = known_marks
                .iter()
                .any(|m| v & mask == m & mask && mask != 0);
            if related && !info.route_tables.contains(&table) {
                info.route_tables.push(table);
            }
        }
    }
    let local_lo_route = route_text.lines().any(|l| {
        let t = l.trim();
        (t.starts_with("local default") || t.starts_with("local 0.0.0.0/0") || t.starts_with("local ::/0"))
            && t.contains("dev lo")
    });
    let tun_route = route_text.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.windows(2).any(|w| {
            w[0] == "dev"
                && (w[1].starts_with("tun")
                    || w[1].starts_with("utun")
                    || w[1] == "Meta"
                    || w[1].starts_with("sing"))
        }) && (l.contains("default") || l.contains("0.0.0.0/1") || l.contains("128.0.0.0/1"))
    });
    if has_tproxy_target {
        ev.push("tproxy-target".into());
    }
    if !info.tproxy_marks.is_empty() {
        ev.push(format!(
            "tproxy-mark={}",
            info.tproxy_marks
                .iter()
                .map(|m| format!("0x{m:x}"))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !info.route_tables.is_empty() {
        ev.push(format!("fwmark-table={}", info.route_tables.join(",")));
    }
    if local_lo_route {
        ev.push("local-lo-route".into());
    }
    if has_redirect_box {
        ev.push("redirect-box-chain".into());
    }
    if tun_route {
        ev.push("tun-route".into());
    }
    info.mode = if has_tproxy_target || (!info.tproxy_marks.is_empty() && local_lo_route) {
        if present {
            ProxyMode::Tproxy
        } else {
            ProxyMode::TproxyStale
        }
    } else if !present {
        ProxyMode::Absent
    } else if has_redirect_box {
        ProxyMode::Redirect
    } else if tun_route {
        ProxyMode::Tun
    } else {
        ev.push("core-no-iptables-hijack".into());
        ProxyMode::Unknown
    };
    if !present && info.mode == ProxyMode::Absent && ev.is_empty() {
        ev.push("no-core".into());
    }
    info.evidence = ev.join(" ");
    info
}

fn run_capture(bin: &str, args: &[&str]) -> String {
    let _slot = if crate::ipt::is_ipt_bin(bin) {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_secs(2)) {
            Some(g) => Some(g),
            None => return String::new(),
        }
    } else { None };
    // 探测专用：失败回空串（分类降级 unknown/absent，不阻塞守护）。
    // iptables 必须带 -w 短等，避免与灌装抢 xtables 锁久等。
    match std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => String::new(),
    }
}

/// 现场快照文本：mangle/nat 的 OUTPUT+PREROUTING（v4/v6）+ ip rule
/// + route。TPROXY 特征主要在 mangle PREROUTING（-j TPROXY）与
/// mangle OUTPUT（打 mark 跳转），nat 看 REDIRECT。
pub fn proxy_mode_snapshot_text() -> (String, String, String) {
    let mut ipt = String::new();
    let mut pulled: Vec<String> = Vec::new(); // (bin,table,chain) 去重
    for bin in ["iptables", "ip6tables"] {
        for (table, chain) in [
            ("mangle", "OUTPUT"),
            ("mangle", "PREROUTING"),
            ("nat", "OUTPUT"),
            ("nat", "PREROUTING"),
        ] {
            let head = run_capture(bin, &["-w", "2", "-t", table, "-S", chain]);
            // 自定义链本体（TPROXY target 多在 BOX_* 子链里）：-S 全表
            // 太大，只在 OUTPUT/PREROUTING 出现 box-like 跳转时补拉该链。
            let jumps: Vec<String> = head
                .lines()
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.len() >= 4 && f[0] == "-A" && (f[1] == "OUTPUT" || f[1] == "PREROUTING") {
                        f.windows(2)
                            .find(|w| w[0] == "-j" && chain_name_boxlike(w[1]))
                            .map(|w| w[1].to_string())
                    } else {
                        None
                    }
                })
                .collect();
            ipt.push_str(&head);
            for j in jumps {
                let key = format!("{bin}|{table}|{j}");
                if pulled.contains(&key) {
                    continue;
                }
                pulled.push(key);
                ipt.push_str(&run_capture(bin, &["-w", "2", "-t", table, "-S", &j]));
            }
        }
    }
    let mut rule = run_capture("ip", &["rule"]);
    rule.push_str(&run_capture("ip", &["-6", "rule"]));
    let mut route = run_capture("ip", &["route", "show", "table", "all"]);
    route.push_str(&run_capture("ip", &["-6", "route", "show", "table", "all"]));
    (ipt, rule, route)
}

pub fn detect_proxy_mode(present: bool, cfg_marks: &[u32]) -> ModeInfo {
    let (ipt, rule, route) = proxy_mode_snapshot_text();
    classify_proxy_mode(present, &ipt, &rule, &route, cfg_marks)
}

// ---- 链序：先过滤后代理 ----
// 本模块 mangle OUTPUT 跳转必须排在 Box 代理跳转（box-like 链 /
/// -j TPROXY / 给包打 proxy mark 的 MARK 规则）之前：否则 Box 先
/// 打 mark，本模块链内 mark RETURN 直接放行，DNS/SNI 全被代理吞
/// （TPROXY 下 DNS 更会被 PREROUTING 劫到代理端口）。自家 net
/// bypass MARK（0x4e5051b0，含 SELF 位）与 app mark 不算代理跳转，
/// 保持它们在前的既有顺序（上游解析旁路靠它）。

fn is_proxy_jump_line(line: &str, proxy_marks: &[u32]) -> bool {
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 4 || f[0] != "-A" || f[1] != "OUTPUT" {
        return false;
    }
    for i in 0..f.len() {
        if f[i] == "-j" && i + 1 < f.len() {
            let tgt = f[i + 1];
            if tgt == "TPROXY" || chain_name_boxlike(tgt) {
                return true;
            }
        }
        if f[i] == "--set-xmark" && i + 1 < f.len() {
            if let Some((v, mask)) = parse_mark_mask(f[i + 1]) {
                if v & OWN_MARK_BITS != 0 || v >> 24 == 0x4e {
                    continue; // 自家 mark 规则
                }
                if proxy_marks.iter().any(|m| v & mask == m & mask && mask & m != 0) {
                    return true;
                }
            }
        }
    }
    false
}

/// 返回 Some(插入位置 1-based)：本模块跳转缺失或排在代理跳转之后，
/// 应把跳转（删旧后）插到该位置。None = 链序正确。
pub fn output_order_insert_pos(
    output_listing: &str,
    our_chains: &[&str],
    proxy_marks: &[u32],
) -> Option<usize> {
    let mut pos = 0usize;
    let mut our_pos: Option<usize> = None;
    let mut proxy_pos: Option<usize> = None;
    for line in output_listing.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 || f[0] != "-A" || f[1] != "OUTPUT" {
            continue;
        }
        pos += 1;
        let is_ours = f
            .windows(2)
            .any(|w| w[0] == "-j" && our_chains.contains(&w[1]));
        if is_ours && our_pos.is_none() {
            our_pos = Some(pos);
        }
        if proxy_pos.is_none() && is_proxy_jump_line(line, proxy_marks) {
            proxy_pos = Some(pos);
        }
    }
    match (our_pos, proxy_pos) {
        (None, _) => Some(proxy_pos.unwrap_or(1)),
        (Some(o), Some(p)) if p < o => Some(p),
        _ => None,
    }
}

// ---- state v2：boxproxy.state 增 mode/uid/marks/evidence ----
// 旧三行（boxproxy/exemptions/checked）位置与格式不变，旧读者
// （panel boxproxy_decide 等）不受影响；新字段追加在后。

#[derive(Clone, Debug, Default)]
pub struct BoxState {
    pub present: bool,
    pub mode: ProxyMode,
    pub proxy_uids: Vec<i32>,
    pub marks: Vec<u32>,
    pub evidence: String,
    pub reason: String,
}

pub fn write_box_proxy_state_full(dir: &Path, st: &BoxState) {
    let content = format!(
        "boxproxy={}\nexemptions={}\nchecked={}\nmode={}\nproxy_uid={}\nproxy_uids={}\nproxy_marks={}\nreason={}\nevidence={}\n",
        box_proxy_word(st.present),
        exemptions_word(st.present),
        crate::tz::format_local(crate::sys::now_unix()),
        st.mode.word(),
        st.proxy_uids
            .iter()
            .copied()
            .filter(|u| *u != 0)
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(","),
        st.proxy_uids
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>()
            .join(","),
        st.marks
            .iter()
            .map(|m| m.to_string())
            .collect::<Vec<_>>()
            .join(","),
        st.reason.replace(['\n', '\r'], " "),
        st.evidence.replace(['\n', '\r'], " "),
    );
    let _ = crate::util::write_file_atomic(&dir.join(BOX_PROXY_STATE_FILE), content.as_bytes());
}

#[allow(dead_code)] // 状态文件兼容口，panel/install 各有读法
pub fn read_box_state(dir: &Path) -> Option<BoxState> {
    let b = std::fs::read(dir.join(BOX_PROXY_STATE_FILE)).ok()?;
    let mut st = BoxState::default();
    let mut seen = false;
    for line in String::from_utf8_lossy(&b).lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim();
        match k {
            "boxproxy" => {
                st.present = v == "present";
                seen = true;
            }
            "mode" => st.mode = ProxyMode::from_word(v),
            "proxy_uids" => {
                st.proxy_uids = v.split(',').filter_map(|s| s.trim().parse().ok()).collect()
            }
            "proxy_marks" => {
                st.marks = v.split(',').filter_map(|s| parse_mark_value(s)).collect()
            }
            "evidence" => st.evidence = v.to_string(),
            "reason" => st.reason = v.to_string(),
            _ => {}
        }
    }
    seen.then_some(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG_MARKS: [u32; 3] = [16777216, 33554432, 50331648];

    #[test]
    fn classify_tproxy_full_signature() {
        let ipt = "\
-P OUTPUT ACCEPT
-A OUTPUT -j BOX_LOCAL
-A PREROUTING -j BOX_EXTERNAL
-A BOX_EXTERNAL -p udp -m udp --dport 53 -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000
-A BOX_EXTERNAL -j TPROXY --on-port 7893 --tproxy-mark 0x1000000/0x1000000
";
        let rule = "100: from all fwmark 0x1000000/0x1000000 lookup 100\n";
        let route = "local default dev lo table 100\n";
        let info = classify_proxy_mode(true, ipt, rule, route, &CFG_MARKS);
        assert_eq!(info.mode, ProxyMode::Tproxy);
        assert_eq!(info.tproxy_marks, vec![0x1000000]);
        assert_eq!(info.tproxy_ports, vec![7893]);
        assert_eq!(info.route_tables, vec!["100".to_string()]);
        assert!(info.evidence.contains("tproxy-target"));
    }

    #[test]
    fn classify_tproxy_stale_when_core_absent() {
        let ipt = "-A BOX_EXTERNAL -j TPROXY --on-port 7893 --tproxy-mark 0x4000000/0x4000000\n";
        let info = classify_proxy_mode(false, ipt, "", "", &CFG_MARKS);
        assert_eq!(info.mode, ProxyMode::TproxyStale);
        // 0x4000000 安全且未被 cfg 覆盖 -> 进有效集
        assert_eq!(
            effective_marks(&CFG_MARKS, &info.tproxy_marks),
            vec![16777216, 33554432, 50331648, 0x4000000]
        );
    }

    #[test]
    fn classify_unknown_and_absent() {
        let info = classify_proxy_mode(true, "-A OUTPUT -j qcom_NWMGR\n", "", "", &CFG_MARKS);
        assert_eq!(info.mode, ProxyMode::Unknown);
        let info = classify_proxy_mode(false, "", "", "", &CFG_MARKS);
        assert_eq!(info.mode, ProxyMode::Absent);
    }

    #[test]
    fn classify_redirect_and_tun() {
        let ipt = "-A BOX_LOCAL -p tcp -j REDIRECT --to-ports 7892\n";
        assert_eq!(
            classify_proxy_mode(true, ipt, "", "", &CFG_MARKS).mode,
            ProxyMode::Redirect
        );
        let route = "default dev tun0 table 2022\n";
        assert_eq!(
            classify_proxy_mode(true, "", "", route, &CFG_MARKS).mode,
            ProxyMode::Tun
        );
    }

    #[test]
    fn mark_safety_and_collision() {
        assert!(mark_safe_to_exempt(0x1000000));
        assert!(mark_safe_to_exempt(0x4000000));
        assert_eq!(mark_collision_reason(0x1), Some("netd-low20"));
        assert_eq!(mark_collision_reason(0x800000), Some("nora-own-bits")); // app allow
        assert_eq!(mark_collision_reason(0x4e500000), Some("nora-connmark-magic"));
        assert!(mark_safe_to_exempt(0x2000000)); // 与 SELF 单比特重叠不算撞
        assert_eq!(mark_collision_reason(0), Some("zero"));
        // 不安全探测 mark 不进有效集；cfg 显式配置照单全收
        assert_eq!(effective_marks(&CFG_MARKS, &[0x1, 0x800000]), CFG_MARKS.to_vec());
        assert_eq!(effective_marks(&[0x1], &[]), vec![0x1]);
        // 已被 cfg mark 覆盖的探测值不重复加（0x3000000 覆盖自身）
        assert_eq!(effective_marks(&CFG_MARKS, &[0x3000000]), CFG_MARKS.to_vec());
    }

    #[test]
    fn output_order_proxy_before_ours() {
        // Box 后启动插到 OUTPUT 第 1 位：本模块被挤到后面 -> 违规，
        // 插入位置 = 代理跳转位置（保自家 net bypass 在前）。
        let listing = "\
-P OUTPUT ACCEPT
-A OUTPUT -d 223.5.5.5/32 -p udp -m udp --dport 53 -m owner --uid-owner 0 -j MARK --set-xmark 0x4e5051b0/0xffffffff
-A OUTPUT -j BOX_LOCAL
-A OUTPUT -j NORA_ADBLOCK
-A OUTPUT -j qcom_NWMGR
";
        assert_eq!(
            output_order_insert_pos(listing, &["NORA_ADBLOCK"], &CFG_MARKS),
            Some(2)
        );
        // 正确顺序：本模块在代理之前
        let ok = "\
-A OUTPUT -d 223.5.5.5/32 -p udp --dport 53 -m owner --uid-owner 0 -j MARK --set-xmark 0x4e5051b0/0xffffffff
-A OUTPUT -j NORA_ADBLOCK
-A OUTPUT -j BOX_LOCAL
";
        assert_eq!(output_order_insert_pos(ok, &["NORA_ADBLOCK"], &CFG_MARKS), None);
        // MARK 打 proxy mark 的跳转同样算代理跳转
        let mark_first = "\
-A OUTPUT -m owner --uid-owner 10123 -j MARK --set-xmark 0x1000000/0x1000000
-A OUTPUT -j NORA_ADBLOCK
";
        assert_eq!(
            output_order_insert_pos(mark_first, &["NORA_ADBLOCK"], &CFG_MARKS),
            Some(1)
        );
        // 缺失本模块跳转 -> 插到代理之前
        assert_eq!(
            output_order_insert_pos("-A OUTPUT -j BOX_LOCAL\n", &["NORA_ADBLOCK"], &CFG_MARKS),
            Some(1)
        );
        assert_eq!(output_order_insert_pos("", &["NORA_ADBLOCK"], &CFG_MARKS), Some(1));
    }

    #[test]
    fn state_v2_roundtrip_keeps_legacy_head() {
        let dir = std::env::temp_dir().join(format!("nora-boxstate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let st = BoxState {
            present: true,
            mode: ProxyMode::Tproxy,
            proxy_uids: vec![0, 10381],
            marks: CFG_MARKS.to_vec(),
            evidence: "tproxy-target".into(),
            reason: "app-core".into(),
        };
        write_box_proxy_state_full(&dir, &st);
        let text = std::fs::read_to_string(dir.join(BOX_PROXY_STATE_FILE)).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("boxproxy=present"));
        assert_eq!(lines.next(), Some("exemptions=on"));
        assert!(lines.next().unwrap().starts_with("checked="));
        let back = read_box_state(&dir).unwrap();
        assert!(back.present);
        assert_eq!(back.mode, ProxyMode::Tproxy);
        assert_eq!(back.proxy_uids, vec![0, 10381]);
        assert_eq!(back.marks, CFG_MARKS.to_vec());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
