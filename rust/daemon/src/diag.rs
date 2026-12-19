//! `diag` subcommand (r87): Rust diagnostics replacing the shell
//! diag-export collection as the primary path (shell stays as
//! fallback). One SUMMARY page: per-item [正常]/[异常]/[未知] plus
//! root-cause pointers, backed by detail files equivalent to the
//! old shell package (daemon/cloud/net/iptables/queues/process/
//! errors/logs/env) — plus the two things the old package lacked:
//! live mangle OUTPUT hook state (it only dumped filter OUTPUT)
//! and the fetch egress probe table (ip rule + per-candidate UDP
//! connect), which is what actually identifies policy-routing
//! download failures like vivo diag 2026-12-16 22:57.
//!
//! Usage: nora-adblockd diag [--out <dir>] [--with-lists]
//! Without --out, prints SUMMARY.txt content to stdout.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

fn read_text(p: &Path) -> String {
    std::fs::read(p)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn kv(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            m.entry(k.trim().to_string())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    m
}

fn get<'a>(m: &'a HashMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or("")
}

fn run(bin: &str, args: &[&str]) -> (String, bool) {
    // r180: 诊断读链也走跨进程 gate, 忙时短等后放弃不堆进程
    let _slot = if crate::ipt::is_ipt_bin(bin) {
        match crate::ipt::ipt_slot_wait(std::time::Duration::from_secs(2)) {
            Some(g) => Some(g),
            None => return ("xtables lock: iptables gate busy".into(), false),
        }
    } else { None };
    // Resolve bare names the way the shell PATH would, with the
    // usual Android locations as fallback.
    let candidates: Vec<String> = if bin.contains('/') {
        vec![bin.to_string()]
    } else {
        vec![
            bin.to_string(),
            format!("/system/bin/{bin}"),
            format!("/data/adb/ksu/bin/{bin}"),
        ]
    };
    for c in candidates {
        if let Ok(out) = std::process::Command::new(&c).args(args).output() {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            if text.is_empty() && !out.stderr.is_empty() {
                text = String::from_utf8_lossy(&out.stderr).into_owned();
            }
            return (text, out.status.success());
        }
    }
    (String::new(), false)
}

fn tail_bytes(p: &Path, max: usize) -> String {
    let Ok(b) = std::fs::read(p) else { return String::new() };
    let start = b.len().saturating_sub(max);
    String::from_utf8_lossy(&b[start..]).into_owned()
}

/// r162: crash-loop 判定。旧口径数 800KB 日志尾全部启动次数，
/// 跨数小时的正常重启（刷包/手动重启，exit rc=0 uptime=604s）
/// 也报异常（diag 1148）。改：只看最近一次启动前 600s 内的
/// 短命（uptime<180s）或非零退出，>=2 次才算 crash-loop。
/// 返回 (窗口内启动次数, 短命/坏退出次数)。
fn recent_crash_stats(log: &str) -> (usize, usize) {
    fn ts(line: &str) -> Option<i64> {
        let b = line.as_bytes();
        if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' {
            return None;
        }
        let n = |a: usize, z: usize| line.get(a..z)?.parse::<i64>().ok();
        let (y, mo, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
        let (h, mi, sec) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
        // days_from_civil (Howard Hinnant)
        let y = if mo <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = if mo > 2 { mo - 3 } else { mo + 9 };
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        Some((era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + sec)
    }
    let mut starts: Vec<i64> = Vec::new();
    let mut bad_exits: Vec<i64> = Vec::new();
    for line in log.lines() {
        let Some(t) = ts(line) else { continue };
        if line.contains("started: version=") {
            starts.push(t);
        } else if line.contains("daemon exited") || line.contains(" exit rc=") {
            let field = |k: &str| -> Option<i64> {
                let i = line.find(k)? + k.len();
                line[i..]
                    .split(|c: char| !c.is_ascii_digit() && c != '-')
                    .next()?
                    .parse()
                    .ok()
            };
            let rc = field("rc=").unwrap_or(0);
            let up = field("uptime=").unwrap_or(i64::MAX);
            if rc != 0 || up < 180 {
                bad_exits.push(t);
            }
        }
    }
    let Some(&last) = starts.iter().max() else {
        return (0, bad_exits.len());
    };
    let in_win = |v: &Vec<i64>| v.iter().filter(|&&t| last - t <= 600 && t <= last).count();
    (in_win(&starts), in_win(&bad_exits))
}

#[cfg(test)]
mod crash_stats_tests {
    use super::recent_crash_stats;
    #[test]
    fn normal_restarts_not_crash_loop() {
        // diag 1148 实样：604s 正常退出后拉起，旧启动跨小时
        let log = "2026-12-18 10:00:00 started: version=1.6.0\n\
                   2026-12-18 11:36:41 started: version=1.6.0\n\
                   2026-12-18 11:46:45 daemon exited rc=0 signal=0 uptime=604s\n\
                   2026-12-18 11:46:50 started: version=1.6.0\n";
        let (starts, bad) = recent_crash_stats(log);
        assert_eq!(bad, 0);
        assert!(starts <= 2);
    }
    #[test]
    fn short_exits_are_crash_loop() {
        let log = "2026-12-18 11:40:00 started: version=1.6.0\n\
                   2026-12-18 11:40:20 daemon exited rc=1 signal=0 uptime=20s\n\
                   2026-12-18 11:40:30 started: version=1.6.0\n\
                   2026-12-18 11:40:50 daemon exited rc=0 signal=9 uptime=20s\n\
                   2026-12-18 11:41:00 started: version=1.6.0\n";
        let (starts, bad) = recent_crash_stats(log);
        assert_eq!(starts, 3);
        assert_eq!(bad, 2);
    }
}

fn count_domains(p: &Path) -> usize {
    read_text(p)
        .lines()
        .filter(|l| {
            let l = l.trim();
            !l.is_empty() && !l.starts_with('#')
        })
        .count()
}

fn pid_alive(pid: i64) -> bool {
    if pid <= 0 {
        return false;
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => match s.rfind(')') {
            Some(i) => {
                let state = s[i + 1..].split_whitespace().next().unwrap_or("");
                state != "Z" && state != "X"
            }
            None => true,
        },
        Err(_) => false,
    }
}

fn proc_cmdline(pid: i64) -> String {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
        .unwrap_or_default()
}

fn error_lines(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            (low.contains("error") || low.contains("fail") || low.contains("panic") || low.contains("fatal"))
                && !low.contains("fail=0")
                && !low.contains("failed=0")
                && !low.contains("error=0")
                && !low.contains("errors=0")
                && !low.contains("sources_fail=0")
                && !low.contains("no error")
        })
        .map(|l| l.to_string())
        .collect()
}

struct Item {
    level: &'static str, // 正常 / 异常 / 未知
    text: String,
}

/// 已恢复的云端单线路失败行：cloud 最终 ok 时，更新途中的
/// 单条线路失败/换线/meta-diff 回退都已被后续成功恢复，
/// SUMMARY 不记异常（明细仍保留在 errors.txt 全量里）。
/// cloud 非 ok 时不降级，照常报异常。watchdog 超时、stale
/// 回收等整轮级事件不在此列，仍报异常。
pub(crate) fn is_recovered_cloud_line(line: &str, cloud_ok: bool) -> bool {
    if !cloud_ok || !line.contains("cloud update:") {
        return false;
    }
    (line.contains(" via ") && line.contains(" failed kind="))
        || line.contains("curl transport failed")
        || line.contains("meta fetch failed")
        || line.contains("diff fetch failed")
        || line.contains("next mirror")
        || line.contains("direct all failed, retry via proxy")
}

/// r111: cloud_status error_kind/error_hint 为空时（shell 某些失败
/// 路径只写 error 文本）从 error 文本推断，kind 口径与 adblock.sh
/// FAIL_KIND 一致（network/timeout/truncated/guard/local/lock/...）。
pub(crate) fn infer_cloud_error(error: &str) -> (&'static str, &'static str) {
    let e = error.to_ascii_lowercase();
    let has = |pats: &[&str]| pats.iter().any(|p| e.contains(p) || error.contains(p));
    if has(&["只拿到", "不足 1000", "解析出 0", "0 条", "truncated", "内容不对", "劫持页"]) {
        ("truncated", "下载到的内容解析不出足够条数（线路返回空/劫持页/残缺）：换线路或换网络重试，看 daemon.log fetch error 的真实原因")
    } else if has(&["dns", "no upstreams", "unreachable", "network is unreachable", "egress", "没有可用线路", "name or service", "nodename"]) {
        ("network", "DNS/出口不通：确认 WiFi/流量本身通、出口探针项正常，再重新更新云端；直连不行可开代理路线重试")
    } else if has(&["timeout", "timed out", "would block", "超时", "预算不足"]) {
        ("timeout", "网络太慢或线路不通时换个网络重试；无代理时走直连即可，不用等代理")
    } else if has(&["骤降", "guard", "膨胀", "护栏"]) {
        ("guard", "新名单条数异常被护栏拦下、旧名单保留：确认上游无误后用 update-rules --force 放行一次")
    } else if has(&["落盘", "空间", "权限", "permission", "no space", "read-only"]) {
        ("local", "本地落盘失败（空间/权限）：检查数据目录空间与权限，旧名单保留未动")
    } else if has(&["lock", "锁", "另一轮", "正在进行"]) {
        ("lock", "等这一轮跑完再重试；若长时间不动，锁会在持有进程退出或心跳超时后自动清掉")
    } else if has(&["tls", "certificate", "cert", "ssl", "handshake"]) {
        ("tls", "TLS 握手/证书失败：多为线路被劫持或系统时间不对，换线路/校时后重试")
    } else if has(&["http", "403", "404", "429", "500", "502", "503"]) {
        ("http", "线路返回 HTTP 错误：换一条下载源线路或稍后重试")
    } else if has(&["中断", "interrupted", "killed"]) {
        ("interrupted", "重新点立即更新；反复中断看诊断包 SUMMARY 的云端/出口项")
    } else if error.trim().is_empty() {
        ("unknown", "cloud_status 无 error 文本：看 daemon.log / update-rules.log 尾部")
    } else {
        ("unknown", "看 daemon.log 里 fetch error / cloud update 行的真实原因，再决定换线路还是换网络")
    }
}

// ---------- r169 自检判定纯函数（diag SUMMARY 与 batch2
// self-check 共用同一口径，防两处漂移） ----------
// 背景 diag1511(r168)：SUMMARY 24 正常 0 异常，但实际 IP 清单
// 1009 塌陷、refresh queried=447 全败 note=dns_egress_dead_abort、
// connmark_allow_hits=0、SNI 队列 3544 包/147s。漏报根因：
// restore 把 ipblock.state 刷成 queried=0 note=ok；connmark 旁路
// 不在 SUMMARY；链检查 v4||v6 即正常；captive bypass=0 也正常；
// cloud ok 不看新鲜度。口径保守防误报：总开关关 skip；守护刚起
// <120s 相关项 skip 说明样本不足；bypass 仅 uptime>=600 且 SNI
// 队列包>=5000 且 hits=0 才 warn。verdict 词表与 self-check 一致
// (ok/warn/fail/skip)，diag 侧映射 正常/异常/异常/未知。

/// 最近一次 IP refresh 证据。优先 ipblock.state 的 last_refresh_*
/// （r169 新字段，restore 只继承不覆盖）；旧文件无此字段时回退
/// queried/query_fail/note；state 已被 restore 刷成 queried=0
/// note=ok（kind!=refresh）时再回退 ipblk.log 尾最后一条带
/// queried= 的 refresh 行。
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RefreshStats {
    pub queried: i64,
    pub query_fail: i64,
    pub note: String,
    pub epoch: i64,
    pub source: &'static str, // last_refresh / state / ipblk_log / none
}

pub(crate) fn parse_refresh_stats(state_text: &str, ipblk_log_tail: &str) -> RefreshStats {
    let st = kv(state_text);
    let lr_q: i64 = get(&st, "last_refresh_queried").parse().unwrap_or(0);
    let lr_f: i64 = get(&st, "last_refresh_query_fail").parse().unwrap_or(0);
    let lr_note = get(&st, "last_refresh_note").to_string();
    let lr_epoch: i64 = get(&st, "last_refresh_epoch").parse().unwrap_or(0);
    // render 恒写 last_refresh_* 默认 0/空：epoch>0 或有计数/note
    // 才算真有 refresh 证据，否则继续回退，别被默认值挡住。
    if lr_epoch > 0 || lr_q > 0 || lr_f > 0 || !lr_note.is_empty() {
        return RefreshStats {
            queried: lr_q,
            query_fail: lr_f,
            note: lr_note,
            epoch: lr_epoch,
            source: "last_refresh",
        };
    }
    let q: i64 = get(&st, "queried").parse().unwrap_or(0);
    let f: i64 = get(&st, "query_fail").parse().unwrap_or(0);
    let note = get(&st, "note").to_string();
    if q > 0 || note.contains("abort") {
        return RefreshStats {
            queried: q,
            query_fail: f,
            note,
            epoch: 0,
            source: "state",
        };
    }
    // state 本身就是 refresh 结论（queried=0 note=ok/no_domains）
    // 时信任它，不拿旧日志翻案；只有 kind!=refresh（restore 刷
    // 掉）或 state 缺失才看 ipblk.log。
    if get(&st, "kind") != "refresh" {
        for line in ipblk_log_tail.lines().rev() {
            if !line.contains("refresh") || !line.contains("queried=") {
                continue;
            }
            let field = |k: &str| -> Option<&str> {
                line.split_whitespace()
                    .find_map(|t| t.strip_prefix(k))
            };
            let Some(lq) = field("queried=").and_then(|v| v.parse::<i64>().ok()) else {
                continue;
            };
            let lf = field("query_fail=")
                .or_else(|| field("fail="))
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            return RefreshStats {
                queried: lq,
                query_fail: lf,
                note: field("note=").unwrap_or("").to_string(),
                epoch: 0,
                source: "ipblk_log",
            };
        }
    }
    RefreshStats {
        queried: q,
        query_fail: f,
        note,
        epoch: 0,
        source: "none",
    }
}

/// refresh 大面积失败：失败率 >90% 且查询量够大（>=100，防小
/// 样本误报；diag1511 queried=447 全败在此列），或 note 含
/// abort 且 queried>=10（egress 死熔断，查询量小也已定性）。
pub(crate) fn refresh_bad(s: &RefreshStats) -> bool {
    (s.queried >= 100 && s.query_fail * 10 > s.queried * 9)
        || (s.queried >= 10 && s.note.contains("abort"))
}

pub(crate) fn daemon_verdict(enabled: bool, alive: bool, uptime_s: i64) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    if !alive {
        return ("fail", "守护未运行".into());
    }
    if uptime_s >= 0 && uptime_s < 120 {
        return ("ok", format!("运行 {uptime_s}s（刚起）"));
    }
    (
        "ok",
        format!(
            "运行 {}s",
            if uptime_s >= 0 { uptime_s.to_string() } else { "?".into() }
        ),
    )
}

pub(crate) fn queues_verdict(
    enabled: bool,
    alive: bool,
    uptime_s: i64,
    bound: Option<usize>,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    let Some(n) = bound else {
        return ("skip", "队列不可读".into());
    };
    if n >= 4 {
        return ("ok", format!("{n} 队列齐全"));
    }
    if alive && uptime_s >= 0 && uptime_s < 120 {
        return (
            "skip",
            format!("{n} 队列，刚起 {uptime_s}s"),
        );
    }
    (
        "warn",
        format!("{n}/4 队列，缺队列放行"),
    )
}

/// connmark 放行旁路：SNI 判定放行后存 connmark，后续包在链头
/// RETURN 不再进队列。hits 长期 0 而 SNI 队列包很多 = 旁路没
/// 生效（每包进用户态判定，卡顿主因形态）。样本不足不报。
pub(crate) fn bypass_verdict(
    enabled: bool,
    alive: bool,
    uptime_s: i64,
    sni_pkts: Option<i64>,
    connmark_hits: Option<i64>,
    // r170: 链上带 connbytes 包数限制时, 旁路未生效也不再每包
    // 进队列 (每连接仅前 16 包), hits=0 不再是卡顿形态, 不 warn。
    connbytes_on_chain: bool,
    // r195: CONNMARK 存位命中。存位>0 证明 verdict mark 已落链,
    // 后续包 RETURN 只是还没来; 与存位=0 (mark 没落/无放行判定)
    // 是两种形态, 旧版只看 RETURN 命中分不开。
    set_hits: Option<i64>,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    if !alive {
        return ("skip", "守护未运行".into());
    }
    let (Some(sni), Some(hits)) = (sni_pkts, connmark_hits) else {
        return ("skip", "计数不可读".into());
    };
    if hits > 0 {
        return ("ok", format!("命中 {hits} · SNI {sni} 包"));
    }
    if set_hits.unwrap_or(0) > 0 {
        return (
            "ok",
            format!(
                "已存位 {} · SNI {sni} 包",
                set_hits.unwrap_or(0)
            ),
        );
    }
    if connbytes_on_chain {
        return (
            "ok",
            format!(
                "命中 0 · SNI {sni} 包 · connbytes 限包"
            ),
        );
    }
    // r182: 门槛 600s/5000 包在临时 root 上永远攒不够 (软重启
    // 频繁、链计数随重建清零), 旁路恒跳过看不出好坏。300s/
    // 1000 包已足够区分: 正常放行连接后续包必命中 connmark。
    if uptime_s < 300 || sni < 1000 {
        return (
            "skip",
            format!("命中 0 · SNI {sni} 包 · 样本不足"),
        );
    }
    (
        "warn",
        format!(
            "旁路未生效：命中 0 · SNI {sni} 包"
        ),
    )
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ChainInfo {
    pub readable: bool, // OUTPUT -S 读得到（iptables 不可用时 false，不误报）
    pub hook: bool,     // mangle OUTPUT 有 NORA_ADBLOCK 跳转
    pub nfqueue_rules: usize, // 链内 NFQUEUE 规则数
    pub order_bad: bool, // 代理跳转排在本模块跳转之前
}

/// 链判定：v4/v6 分别判，不再 v4||v6 即正常。v6 只在
/// v6_expected（有 v6 默认路由+全局地址）时要求跳转/REJ/NFQUEUE，
/// 无 v6 网络时 v6 缺链是常态。REJ 跳转缺失、NFQUEUE<4、链序
/// 被代理压在前面都记问题。
#[allow(clippy::too_many_arguments)]
pub(crate) fn chains_verdict(
    enabled: bool,
    alive: bool,
    uptime_s: i64,
    v4: ChainInfo,
    v6: Option<ChainInfo>,
    rej4: Option<bool>,
    rej6: Option<bool>,
    v6_expected: bool,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    if !alive {
        return ("skip", "守护未运行".into());
    }
    if !v4.readable {
        return ("skip", "链不可读".into());
    }
    let mut problems: Vec<String> = Vec::new();
    if !v4.hook {
        problems.push("mangle OUTPUT 无 NORA_ADBLOCK 跳转(v4)".into());
    }
    if v4.nfqueue_rules < 4 {
        problems.push(format!("v4 链内 NFQUEUE 规则 {} 条（<4，判定入口残缺）", v4.nfqueue_rules));
    }
    if rej4 == Some(false) {
        problems.push("filter OUTPUT 无 NORA_ADBLOCK_REJ 跳转(v4)".into());
    }
    if v4.order_bad {
        problems.push("v4 链序：Box 代理跳转排在本模块跳转之前（先代理后过滤）".into());
    }
    if v6_expected {
        match v6 {
            Some(c6) if c6.readable => {
                if !c6.hook {
                    problems.push("mangle OUTPUT 无 NORA_ADBLOCK 跳转(v6，v6 流量绕过判定)".into());
                }
                if c6.nfqueue_rules < 4 {
                    problems.push(format!("v6 链内 NFQUEUE 规则 {} 条（<4）", c6.nfqueue_rules));
                }
                if rej6 == Some(false) {
                    problems.push("filter OUTPUT 无 NORA_ADBLOCK_REJ 跳转(v6)".into());
                }
                if c6.order_bad {
                    problems.push("v6 链序：Box 代理跳转排在本模块跳转之前".into());
                }
            }
            _ => problems.push("有 v6 默认路由但 ip6tables 链状态不可读".into()),
        }
    }
    let detail = format!(
        "v4 hook={} nfqueue={} rej={} v6_expected={} v6_hook={}",
        v4.hook as u8,
        v4.nfqueue_rules,
        rej4.map(|b| (b as u8).to_string()).unwrap_or_else(|| "?".into()),
        v6_expected as u8,
        v6.map(|c| (c.hook as u8).to_string()).unwrap_or_else(|| "?".into())
    );
    if problems.is_empty() {
        return ("ok", "链齐全".into());
    }
    if uptime_s >= 0 && uptime_s < 120 {
        return (
            "skip",
            format!("守护刚起 {uptime_s}s 可能还在 apply 建链，样本不足：{}（{detail}）", problems.join("；")),
        );
    }
    ("warn", format!("{}（{detail}）", problems.join("；")))
}

/// IP 层（档位2）：清单塌陷（<2000）/refresh 大面积失败 warn，
/// applied=0 fail（形同虚设）。r173: 守护刚起 <120s 只 skip——
/// 临时 root 开机实拍 uptime=16s 就报塌陷，但清单/refresh 证据
/// 是重启前的旧账、本轮 refresh 还没跑（r171 换通道重试要时间），
/// 开机打开面板全是误报。120s 后照常 warn（diag1511 uptime=147s
/// 塌陷仍报，漏报防线不丢）。
pub(crate) fn ipblk_verdict(
    enabled: bool,
    mode: &str,
    uptime_s: i64,
    list_n: i64,
    applied: Option<i64>,
    stats: &RefreshStats,
    // r183: 本轮 refresh 进行中时 list/applied 是上一轮旧账
    // (vivo 刷新+灌装 >120s, 诊断 2009 uptime=178s 仍在刷,
    // 同包 self-check 清单已恢复 7981 却报塌陷 1009)。
    refreshing: bool,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    if mode != "2" {
        return ("skip", format!("档位 {mode}"));
    }
    if uptime_s >= 0 && uptime_s < 120 {
        return (
            "skip",
            format!(
                "IP 层档位2 list={list_n}，守护刚起 {uptime_s}s 本轮 refresh/灌装未完成，样本不足（清单是重启前旧账）"
            ),
        );
    }
    if refreshing && (list_n < 2000 || applied == Some(0)) {
        return (
            "skip",
            format!(
                "IP 层档位2 list={list_n} applied={}，本轮 refresh 进行中，清单/灌装是上一轮旧账，等刷新完成再判",
                applied.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
            ),
        );
    }
    let mut problems: Vec<String> = Vec::new();
    let mut applied_zero = false;
    if list_n > 0 && list_n < 2000 {
        problems.push(format!("IP 清单塌陷 list={list_n}（<2000，正常万级）"));
    } else if list_n == 0 && (refresh_bad(stats) || uptime_s >= 600) {
        problems.push("IP 清单为空 list=0".into());
    }
    if refresh_bad(stats) {
        problems.push(format!(
            "IP refresh 大面积失败 queried={} query_fail={} note={}（来源 {}）",
            stats.queried,
            stats.query_fail,
            if stats.note.is_empty() { "?" } else { &stats.note },
            stats.source
        ));
    }
    match applied {
        Some(0) => {
            if uptime_s >= 0 && uptime_s < 120 {
                if problems.is_empty() {
                    return (
                        "skip",
                        format!("IP 层档位2 list={list_n} applied=0，守护刚起 {uptime_s}s 灌装中，样本不足"),
                    );
                }
            } else {
                applied_zero = true;
                problems.push(format!("IP 层 applied=0（清单 {list_n} 条但内核 0 条，形同虚设）"));
            }
        }
        None => {
            if !(uptime_s >= 0 && uptime_s < 120) {
                problems.push("ipblk.apply 缺失/不可读，applied 未知".into());
            } else if problems.is_empty() {
                return ("skip", format!("IP 层档位2 list={list_n}，守护刚起 {uptime_s}s，apply 状态未落，样本不足"));
            }
        }
        Some(_) => {}
    }
    let detail = format!(
        "list={list_n} applied={} refresh_queried={} refresh_fail={} note={}",
        applied.map(|n| n.to_string()).unwrap_or_else(|| "?".into()),
        stats.queried,
        stats.query_fail,
        if stats.note.is_empty() { "?" } else { &stats.note }
    );
    if problems.is_empty() {
        if list_n == 0 {
            return ("skip", format!("IP 层档位2 清单还没产出（{detail}），等 refresh 完成"));
        }
        return ("ok", format!("生效 {} / 清单 {list_n}", applied.unwrap_or(0)));
    }
    (
        if applied_zero { "fail" } else { "warn" },
        format!("{}（{detail}）", problems.join("；")),
    )
}

/// r171: 从 iptables -L -v -n -x NORA_ADBLOCK 计数文本里汇总
/// captive bypass MARK 命中包数 (v4+v6 调用方相加)。诊断 1600
/// bypass_ip=8 就报正常, 实际命中 v4 43/v6 3512 且 WiFi 仍无
/// 互联网——命中数是区分"探测没走名单 IP"与"打标了仍失败
/// (BOX_LOCAL 不认 bypass/上游问题)"的唯一证据, 必须进 SUMMARY。
pub(crate) fn parse_captive_mark_hits(counts: &str) -> u64 {
    let mut total = 0u64;
    for line in counts.lines() {
        if line.contains("MARK xset 0x2000000/0x3000000") {
            if let Some(pkts) = line.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                total += pkts;
            }
        }
    }
    total
}

/// r182: vivo 等厂商 captive_portal_server 恒 null, 实际探测
/// 主机在 captive_portal_http_url (wifi.vivo.com.cn)。只看
/// server 键恒"读不到"跳过, 修复没生效也看不出来 (诊断
/// 1954)。server 为空/null 时取 http_url 的 host 为实际值。
pub(crate) fn captive_effective_server(server: &str, http_url: &str) -> String {
    let s = server.trim();
    if !s.is_empty() && s != "null" {
        return s.to_string();
    }
    let u = http_url.trim();
    let rest = u
        .strip_prefix("http://")
        .or_else(|| u.strip_prefix("https://"))
        .unwrap_or(u);
    let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("").trim();
    if host.is_empty() || host == "null" {
        String::new()
    } else {
        host.to_string()
    }
}

pub(crate) fn captive_verdict(
    enabled: bool,
    fix_on: bool,
    server: Option<&str>,
    bypass_ips: usize,
    uptime_s: i64,
    mark_hits: Option<u64>,
    // r195: bypass MARK 规则只在 Box 在场时装 (rules.rs 门控),
    // Box 不在场 hits 结构性恒 0、探测本就直连。旧版不看 Box
    // 在不在, 临时 root 无 Box 时恒 warn (诊断 2348)。
    box_present: Option<bool>,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    if !fix_on {
        return ("skip", "修复未开启".into());
    }
    let server = server.map(|s| s.trim()).filter(|s| !s.is_empty() && *s != "null");
    let Some(server) = server else {
        // r173: 刚开机 settings 服务未就绪读不到是常态，注明免误读。
        if uptime_s >= 0 && uptime_s < 120 {
            return (
                "skip",
                format!("captive_portal_server 读不到（守护刚起 {uptime_s}s，settings 可能未就绪）"),
            );
        }
        return ("skip", "探测服务器读不到".into());
    };
    if server != "conn1.oppomobile.com" {
        return (
            "warn",
            format!("captive 探测服务器={server}（期望 conn1.oppomobile.com，wifi-captive-fix 未生效）bypass_ip={bypass_ips}"),
        );
    }
    if box_present == Some(false) {
        return (
            "ok",
            format!("直连 · bypass {bypass_ips} IP"),
        );
    }
    if bypass_ips == 0 {
        if uptime_s >= 0 && uptime_s < 120 {
            return ("skip", format!("captive server 正确但 bypass IP=0，守护刚起 {uptime_s}s 解析中，样本不足"));
        }
        return (
            "warn",
            "captive bypass IP=0（探测域解析没落 captive_ips.txt，探测连接仍可能被 Box 接走报无互联网）".into(),
        );
    }
    match mark_hits {
        // 名单有 IP 但探测从未命中且守护已跑够久: 探测 IP 不在
        // 名单/探测没发/Box 在本模块之前接走, bypass 形同虚设。
        Some(0) if uptime_s >= 600 => (
            "warn",
            format!(
                "captive server=conn1.oppomobile.com bypass_ip={bypass_ips} 但 bypass MARK 命中=0（守护已跑 {uptime_s}s 探测未走名单 IP，WiFi 仍可能误报无互联网，看 iptables-counts 的 BOX_LOCAL）"
            ),
        ),
        Some(h) => (
            "ok",
            format!("bypass {bypass_ips} IP · 命中 {h}"),
        ),
        None => ("ok", format!("bypass {bypass_ips} IP")),
    }
}

pub(crate) fn box_verdict(
    enabled: bool,
    present: Option<bool>,
    exemptions: &str,
    mode: &str,
) -> (&'static str, String) {
    if !enabled {
        return ("skip", "总开关关".into());
    }
    match present {
        None => ("skip", "状态未知".into()),
        Some(false) => ("skip", "未在场".into()),
        Some(true) => {
            if exemptions != "on" {
                return (
                    "warn",
                    format!(
                        "Box 在场但 exemptions={}（豁免未装，代理流量会被自家判定误拦/误放）mode={}",
                        if exemptions.is_empty() { "?" } else { exemptions },
                        if mode.is_empty() { "?" } else { mode }
                    ),
                );
            }
            if mode.is_empty() || mode == "unknown" {
                return ("warn", "Box 在场但模式 unknown（劫持形态未识别，豁免口径可能不对）".into());
            }
            if mode == "tproxy-stale" {
                return (
                    "warn",
                    "Box 模式 tproxy-stale（核心不在但 TPROXY 链/路由残留，仍可能劫持流量）".into(),
                );
            }
            ("ok", format!("{mode} · 豁免开"))
        }
    }
}

/// cloud ok 新鲜度：last_success_ts 距今超过 2*interval+6h 记
/// 陈旧（自动更新本应在一个 interval 内再成功一次，留一倍
/// interval + 6h 宽限防关机/无网误报）。返回 Some(age_s)=陈旧。
pub(crate) fn cloud_stale_age(
    status: &str,
    last_success_ts: i64,
    now: i64,
    interval_h: i64,
) -> Option<i64> {
    if status != "ok" || last_success_ts <= 0 || now <= last_success_ts {
        return None;
    }
    let interval_h = interval_h.clamp(1, 720);
    let age = now - last_success_ts;
    (age > 2 * interval_h * 3600 + 6 * 3600).then_some(age)
}

/// -S OUTPUT listing 里某链跳转是否存在。
pub(crate) fn output_has_jump(listing: &str, chain: &str) -> bool {
    listing.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 4
            && f[0] == "-A"
            && f[1] == "OUTPUT"
            && f.windows(2).any(|w| w[0] == "-j" && w[1] == chain)
    })
}

/// -S 链 listing 里 NFQUEUE 规则数。
pub(crate) fn chain_nfqueue_rules(listing: &str) -> usize {
    listing
        .lines()
        .filter(|l| l.starts_with("-A") && l.contains("NFQUEUE"))
        .count()
}

/// -L -v -n -x 链 listing 解析 (SNI 队列包数, connmark 放行
/// RETURN 命中数)。-L 形态 target 在第 3 列、队列号写作
/// "NFQUEUE num 1"；兼容 -S 形态 "--queue-num 1"。计数列
/// f[0]=pkts（-x 精确，缩写走 panel::parse_ipt_count 兜底）。
pub(crate) fn parse_sni_connmark(listing: &str) -> (i64, i64, i64) {
    let (mut sni, mut hits, mut set_hits) = (0i64, 0i64, 0i64);
    for line in listing.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let pkts = crate::panel::parse_ipt_count(f[0]);
        let is_sni_queue = f.windows(2).any(|w| {
            (w[0] == "num" || w[0] == "--queue-num" || w[0] == "queue-num") && w[1] == "1"
        }) && line.contains("NFQUEUE");
        if is_sni_queue {
            sni += pkts;
        }
        if f[2] == "RETURN" && line.contains("connmark match") && line.contains("0x4e520001") {
            hits += pkts;
        }
        // r195: 链尾 CONNMARK 存位行 (mark match 0x400000)
        if f[2] == "CONNMARK" && line.contains("CONNMARK set 0x4e520001") {
            set_hits += pkts;
        }
    }
    (sni, hits, set_hits)
}

/// self-check verdict -> SUMMARY 等级。
pub(crate) fn diag_level(verdict: &str) -> &'static str {
    match verdict {
        "ok" => "正常",
        "warn" | "fail" => "异常",
        _ => "未知",
    }
}

/// config PROXY_MARKS（逗号分隔十进制/0x），缺失/全坏回默认三 mark。
pub(crate) fn proxy_marks_from_config(v: &str) -> Vec<u32> {
    let marks: Vec<u32> = v
        .split(',')
        .filter_map(|s| crate::boxproxy::parse_mark_value(s.trim()))
        .filter(|m| *m != 0)
        .collect();
    if marks.is_empty() {
        vec![16777216, 33554432, 50331648]
    } else {
        marks
    }
}

#[cfg(test)]
mod r169_verdict_tests {
    use super::*;

    fn stats(q: i64, f: i64, note: &str) -> RefreshStats {
        RefreshStats {
            queried: q,
            query_fail: f,
            note: note.into(),
            epoch: 1,
            source: "last_refresh",
        }
    }

    #[test]
    fn bypass_sample_insufficient_not_reported() {
        // diag1511 形态但样本未达门槛：uptime 147s / SNI 3544 包
        // 都不报（保守口径），达门槛才 warn。
        assert_eq!(bypass_verdict(true, true, 147, Some(3544), Some(0), false, None).0, "skip");
        // r182 门槛 300s/1000 包 (临时 root 攒不够旧门槛恒跳过)
        assert_eq!(bypass_verdict(true, true, 299, Some(99999), Some(0), false, None).0, "skip");
        assert_eq!(bypass_verdict(true, true, 300, Some(999), Some(0), false, None).0, "skip");
        assert_eq!(bypass_verdict(true, true, 300, Some(1000), Some(0), false, None).0, "warn");
        assert_eq!(bypass_verdict(true, true, 3600, Some(50000), Some(0), false, None).0, "warn");
        // hits>0 旁路在生效；总开关关/守护未运行/计数不可读 skip
        assert_eq!(bypass_verdict(true, true, 3600, Some(50000), Some(1), false, None).0, "ok");
        assert_eq!(bypass_verdict(false, true, 3600, Some(50000), Some(0), false, None).0, "skip");
        assert_eq!(bypass_verdict(true, false, 3600, Some(50000), Some(0), false, None).0, "skip");
        assert_eq!(bypass_verdict(true, true, 3600, None, Some(0), false, None).0, "skip");
        assert_eq!(bypass_verdict(true, true, 3600, Some(50000), None, false, None).0, "skip");
        // r170: 链带 connbytes 时 hits=0 不 warn（每连接仅前 16 包）
        assert_eq!(bypass_verdict(true, true, 3600, Some(50000), Some(0), true, None).0, "ok");
        assert_eq!(bypass_verdict(true, true, 600, Some(5000), Some(0), true, None).0, "ok");
    }

    #[test]
    fn ipblk_collapse_and_refresh_fail_reported() {
        // diag1511：清单 1009 塌陷 + queried=447 全败 abort
        let bad = stats(447, 447, "dns_egress_dead_abort");
        let (v, r) = ipblk_verdict(true, "2", 147, 1009, Some(1009), &bad, false);
        assert_eq!(v, "warn", "{r}");
        assert!(r.contains("塌陷"), "{r}");
        assert!(r.contains("refresh"), "{r}");
        // applied=0 fail；刚起 <120s 只 skip（灌装中）
        let good = stats(5000, 10, "ok");
        assert_eq!(ipblk_verdict(true, "2", 3600, 12000, Some(0), &good, false).0, "fail");
        assert_eq!(ipblk_verdict(true, "2", 60, 12000, Some(0), &good, false).0, "skip");
        // r173: 刚起 <120s 证据是重启前旧账只 skip（临时 root
        // 开机 uptime=16s 误报实拍）；120s 起照常 warn。
        assert_eq!(ipblk_verdict(true, "2", 16, 1009, Some(937), &bad, false).0, "skip");
        assert_eq!(ipblk_verdict(true, "2", 119, 1009, Some(0), &bad, false).0, "skip");
        assert_eq!(ipblk_verdict(true, "2", 120, 1009, Some(937), &bad, false).0, "warn");
        // 正常面 ok；非档位2/总开关关 skip；清单未产出 skip
        assert_eq!(ipblk_verdict(true, "2", 3600, 12000, Some(12000), &good, false).0, "ok");
        assert_eq!(ipblk_verdict(true, "1", 3600, 0, Some(0), &bad, false).0, "skip");
        assert_eq!(ipblk_verdict(false, "2", 3600, 0, Some(0), &bad, false).0, "skip");
        assert_eq!(ipblk_verdict(true, "2", 60, 0, Some(0), &stats(0, 0, ""), false).0, "skip");
        // 失败率边界：>90% 才报，=90% 不报；小样本不报
        assert!(!refresh_bad(&stats(1000, 900, "ok")));
        assert!(refresh_bad(&stats(1000, 901, "ok")));
        assert!(!refresh_bad(&stats(50, 50, "ok")));
        assert!(refresh_bad(&stats(50, 50, "dns_egress_dead_abort")));
        assert!(!refresh_bad(&stats(5, 5, "dns_egress_dead_abort")));
    }

    #[test]
    fn refresh_stats_survives_restore_wash() {
        // restore 把 queried/note 刷成 0/ok，last_refresh_* 还在
        let state = "kind=restore\nqueried=0\nquery_fail=0\nnote=ok\n\
                     last_refresh_queried=447\nlast_refresh_query_ok=0\n\
                     last_refresh_query_fail=447\n\
                     last_refresh_note=dns_egress_dead_abort\n\
                     last_refresh_epoch=1766000000\n";
        let s = parse_refresh_stats(state, "");
        assert_eq!(s.source, "last_refresh");
        assert_eq!((s.queried, s.query_fail), (447, 447));
        assert!(refresh_bad(&s));
        // 旧文件无 last_refresh_*：state 本身有证据直接用
        let s = parse_refresh_stats("kind=refresh\nqueried=5201\nquery_fail=5116\nnote=ok\n", "");
        assert_eq!(s.source, "state");
        assert!(refresh_bad(&s));
        // 旧文件 + restore 刷掉：回退 ipblk.log 最后 refresh 行
        let log = "2026-12-18 15:00:00 refresh rc=0 ok=1 kind=refresh queried=447 fail=447 note=dns_egress_dead_abort\n\
                   2026-12-18 15:01:00 restore done\n";
        let s = parse_refresh_stats("kind=restore\nqueried=0\nquery_fail=0\nnote=ok\n", log);
        assert_eq!(s.source, "ipblk_log");
        assert_eq!((s.queried, s.query_fail), (447, 447));
        assert!(refresh_bad(&s));
        // state 本身是 refresh 结论时不拿旧日志翻案
        let s = parse_refresh_stats("kind=refresh\nqueried=0\nquery_fail=0\nnote=ok\n", log);
        assert_eq!(s.source, "none");
        assert!(!refresh_bad(&s));
        // last_refresh_* 全默认 0/空（从未 refresh）不挡回退
        let s = parse_refresh_stats(
            "kind=restore\nqueried=0\nnote=ok\nlast_refresh_queried=0\nlast_refresh_query_fail=0\nlast_refresh_note=\nlast_refresh_epoch=0\n",
            log,
        );
        assert_eq!(s.source, "ipblk_log");
    }

    #[test]
    fn chains_v4_v6_judged_separately() {
        let good4 = ChainInfo { readable: true, hook: true, nfqueue_rules: 6, order_bad: false };
        let missing6 = ChainInfo { readable: true, hook: false, nfqueue_rules: 0, order_bad: false };
        // v4 好 v6 缺 + 有 v6 流量面：旧 || 口径正常，新口径 warn
        let (v, r) = chains_verdict(true, true, 3600, good4, Some(missing6), Some(true), Some(false), true);
        assert_eq!(v, "warn", "{r}");
        assert!(r.contains("v6"), "{r}");
        // 无 v6 流量面时 v6 缺链不报
        assert_eq!(
            chains_verdict(true, true, 3600, good4, Some(missing6), Some(true), Some(false), false).0,
            "ok"
        );
        // REJ 缺失 / NFQUEUE<4 / 链序坏各自报
        assert_eq!(chains_verdict(true, true, 3600, good4, None, Some(false), None, false).0, "warn");
        let thin = ChainInfo { nfqueue_rules: 3, ..good4 };
        assert_eq!(chains_verdict(true, true, 3600, thin, None, Some(true), None, false).0, "warn");
        let order = ChainInfo { order_bad: true, ..good4 };
        assert_eq!(chains_verdict(true, true, 3600, order, None, Some(true), None, false).0, "warn");
        // 刚起样本不足 skip；总开关关 skip；不可读 skip 不误报
        assert_eq!(chains_verdict(true, true, 60, missing6, None, Some(false), None, false).0, "skip");
        assert_eq!(chains_verdict(false, true, 3600, missing6, None, Some(false), None, false).0, "skip");
        assert_eq!(
            chains_verdict(true, true, 3600, ChainInfo::default(), None, None, None, false).0,
            "skip"
        );
    }

    #[test]
    fn queues_captive_box_cloud_boundaries() {
        // queues：四齐才 ok，2 个旧口径 ok 新口径 warn
        assert_eq!(queues_verdict(true, true, 3600, Some(4)).0, "ok");
        assert_eq!(queues_verdict(true, true, 3600, Some(2)).0, "warn");
        assert_eq!(queues_verdict(true, true, 60, Some(2)).0, "skip");
        assert_eq!(queues_verdict(false, false, -1, Some(0)).0, "skip");
        assert_eq!(queues_verdict(true, true, 3600, None).0, "skip");
        // captive：fix 开 bypass=0 warn，刚起 skip，fix 关 skip
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 0, 3600, None, Some(true)).0, "warn");
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 0, 60, None, Some(true)).0, "skip");
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 3, 3600, Some(43), Some(true)).0, "ok");
        assert_eq!(captive_verdict(true, true, Some("connectivitycheck.gstatic.com"), 3, 3600, None, Some(true)).0, "warn");
        assert_eq!(captive_verdict(true, false, Some("x"), 0, 3600, None, Some(true)).0, "skip");
        assert_eq!(captive_verdict(true, true, Some("null"), 0, 3600, None, Some(true)).0, "skip");
        // r182: vivo server=null + http_url=wifi.vivo.com.cn 形态
        assert_eq!(
            captive_effective_server("null", "http://wifi.vivo.com.cn/generate_204"),
            "wifi.vivo.com.cn"
        );
        assert_eq!(
            captive_effective_server("conn1.oppomobile.com", "http://wifi.vivo.com.cn/generate_204"),
            "conn1.oppomobile.com"
        );
        assert_eq!(captive_effective_server("null", "null"), "");
        assert_eq!(
            captive_verdict(true, true, Some("wifi.vivo.com.cn"), 10, 479, None, Some(true)).0,
            "warn"
        );
        // r171: 名单有 IP 但 MARK 命中=0 且跑够久 warn; 刚起不误报
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 8, 3600, Some(0), Some(true)).0, "warn");
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 8, 300, Some(0), Some(true)).0, "ok");
        // r195: Box 不在场 hits=0 不 warn (诊断 2348 临时 root)
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 32, 1245, Some(0), Some(false)).0, "ok");
        assert_eq!(captive_verdict(true, true, Some("conn1.oppomobile.com"), 0, 3600, Some(0), Some(false)).0, "ok");
        // r195: 存位>0 旁路已武装
        assert_eq!(bypass_verdict(true, true, 3600, Some(50000), Some(0), false, Some(7)).0, "ok");
        // r171: 命中数解析 (诊断 1600 原文形态 v4 43 + v6 3512)
        let counts = "      43     7628 MARK       tcp  --  *      *       0.0.0.0/0            180.163.151.162      multiport dports 80,443 MARK xset 0x2000000/0x3000000\n       0        0 MARK       udp  --  *      *       0.0.0.0/0            180.163.151.162      multiport dports 80,443 MARK xset 0x2000000/0x3000000\n    3512   264649 MARK       tcp  --  *      *       ::/0                 240e:95c:3014:25::33  multiport dports 80,443 MARK xset 0x2000000/0x3000000\n      43     7628 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            mark match 0x2000000/0x2000000\n";
        assert_eq!(parse_captive_mark_hits(counts), 3555);
        assert_eq!(parse_captive_mark_hits(""), 0);
        // box：absent skip，present+off/unknown warn
        assert_eq!(box_verdict(true, Some(false), "off", "absent").0, "skip");
        assert_eq!(box_verdict(true, None, "", "").0, "skip");
        assert_eq!(box_verdict(true, Some(true), "off", "tproxy").0, "warn");
        assert_eq!(box_verdict(true, Some(true), "on", "unknown").0, "warn");
        assert_eq!(box_verdict(true, Some(true), "on", "").0, "warn");
        assert_eq!(box_verdict(true, Some(true), "on", "tproxy").0, "ok");
        // cloud 新鲜度：interval=12h 阈值 30h
        let now = 1_766_000_000i64;
        assert!(cloud_stale_age("ok", now - 29 * 3600, now, 12).is_none());
        assert!(cloud_stale_age("ok", now - 31 * 3600, now, 12).is_some());
        assert!(cloud_stale_age("fail", now - 100 * 3600, now, 12).is_none());
        assert!(cloud_stale_age("ok", 0, now, 12).is_none());
        assert!(cloud_stale_age("ok", now + 3600, now, 12).is_none());
        // daemon
        assert_eq!(daemon_verdict(true, false, -1).0, "fail");
        assert_eq!(daemon_verdict(true, true, 30).0, "ok");
        assert_eq!(daemon_verdict(false, false, -1).0, "skip");
    }

    #[test]
    fn parse_chain_listings() {
        let out = "-P OUTPUT ACCEPT\n-A OUTPUT -j BOX_LOCAL\n-A OUTPUT -j NORA_ADBLOCK\n";
        assert!(output_has_jump(out, "NORA_ADBLOCK"));
        assert!(!output_has_jump(out, "NORA_ADBLOCK_REJ"));
        let chain = "-N NORA_ADBLOCK\n-A NORA_ADBLOCK -p udp -j NFQUEUE --queue-num 0 --queue-bypass\n\
                     -A NORA_ADBLOCK -p tcp -j NFQUEUE --queue-num 1 --queue-bypass\n";
        assert_eq!(chain_nfqueue_rules(chain), 2);
        // -L -v -n -x 形态
        let lv = "Chain NORA_ADBLOCK (1 references)\n    pkts bytes target     prot opt in     out     source               destination\n\
                  12345  678900 RETURN     all  --  *      *       0.0.0.0/0            0.0.0.0/0            connmark match 0x4e520001/0x4e52ffff\n\
                   3544  200000 NFQUEUE    tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            multiport dports 443,80 NFQUEUE num 1\n\
                    999   50000 NFQUEUE    udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:53 NFQUEUE num 0\n\
                    77    4000 CONNMARK   all  --  *      *       0.0.0.0/0            0.0.0.0/0            mark match 0x400000/0x400000 CONNMARK set 0x4e520001\n";
        assert_eq!(parse_sni_connmark(lv), (3544, 12345, 77));
    }
}

pub fn diag_cmd(args: &[String]) -> i32 {
    let mut out_dir: Option<PathBuf> = None;
    let mut with_lists = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--with-lists" | "--with-logs" => {
                with_lists = true;
                i += 1;
            }
            other => {
                eprintln!("diag: unknown arg {other}");
                return 1;
            }
        }
    }
    let data = crate::paths::data_dir();
    let now = crate::sys::now_unix();
    let cleaned_temps = crate::panel::cleanup_stale_temps(&data);
    let mut items: Vec<Item> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let mut item = |level: &'static str, text: String| items.push(Item { level, text });

    // ---- versions / root mode ----
    let module_prop = read_text(&crate::paths::module_prop_path());
    let mp = kv(&module_prop);
    let module_version = get(&mp, "version").to_string();
    let module_vc = get(&mp, "versionCode").to_string();
    // r97: root_mode.state 键名是 root_mode/root_manager (adblock.sh
    // nora_root_info 落盘), 旧版读 mode/manager 恒空误报未知;
    // state 缺失时回退 .ksu_runtime 官方信号 (service 捕获)。
    let root_state = kv(&read_text(&data.join("run/root_mode.state")));
    let mut root_mode = get(&root_state, "root_mode").to_string();
    if root_mode.is_empty() {
        root_mode = get(&root_state, "mode").to_string();
    }
    let mut root_manager = get(&root_state, "root_manager").to_string();
    if root_manager.is_empty() {
        root_manager = get(&root_state, "manager").to_string();
    }
    if root_mode.is_empty() {
        let ksu_rt = kv(&read_text(&data.join("run/.ksu_runtime")));
        root_mode = match get(&ksu_rt, "mode") {
            "late-load" => "jailbreak".to_string(),
            "built-in" => "gki".to_string(),
            "lkm" => "lkm".to_string(),
            _ => String::new(),
        };
        if !root_mode.is_empty() && root_manager.is_empty() {
            root_manager = "kernelsu".to_string();
        }
    }
    // ---- daemon process ----
    let pidfile = read_text(&data.join("run/daemon.pid"));
    let pid_fields: Vec<&str> = pidfile.split_whitespace().collect();
    let daemon_pid: i64 = pid_fields.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let running_version = pid_fields.get(2).copied().unwrap_or("").to_string();
    let daemon_alive = pid_alive(daemon_pid);
    let daemon_cmdline = if daemon_alive { proc_cmdline(daemon_pid) } else { String::new() };
    let daemon_exe = if daemon_alive {
        std::fs::read_link(format!("/proc/{daemon_pid}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    // uptime from /proc/<pid>/stat starttime vs /proc/uptime (ticks=100)
    let mut daemon_uptime_s: i64 = -1;
    if daemon_alive {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{daemon_pid}/stat")) {
            if let Some(rparen) = stat.rfind(')') {
                let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
                // fields[0]=state(field3); starttime is field22 => index 19
                if let Some(start_ticks) = fields.get(19).and_then(|s| s.parse::<i64>().ok()) {
                    let uptime: f64 = read_text(Path::new("/proc/uptime"))
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0.0);
                    daemon_uptime_s = uptime as i64 - start_ticks / 100;
                }
            }
        }
    }
    if !module_version.is_empty() && module_version != crate::paths::DAEMON_VERSION {
        item(
            "异常",
            format!(
                "版本不一致 module={module_version} binary={}（守护会拒绝启动，刷完整包/软重启）",
                crate::paths::DAEMON_VERSION
            ),
        );
        roots.push("版本不一致：模块与守护二进制不是同一版".into());
    } else if daemon_alive {
        item(
            "正常",
            format!("版本 module={module_version} vc={module_vc} binary={} running={running_version}", crate::paths::DAEMON_VERSION),
        );
    } else {
        // r111: 守护未运行时 running 版本无从确认，不记正常。
        item(
            "未知",
            format!("版本 module={module_version} vc={module_vc} binary={} 一致，但守护未运行、running 版本无法确认（守护起来后看 pidfile 版本）", crate::paths::DAEMON_VERSION),
        );
    }
    match root_mode.as_str() {
        // r111: jailbreak 是已知模式，不记未知；记正常并提示软重启。
        "jailbreak" => item(
            "正常",
            format!("root 模式 jailbreak（{root_manager} late-load 临时 root，已识别）：完整重启后失效，需重跑临时 root 再软重启；新版待软重启生效，不要完整重启"),
        ),
        "" => item("未知", "root 模式未知（root_mode.state 缺失）".into()),
        other => item("正常", format!("root 模式 {other}（{root_manager}）")),
    }

    if daemon_alive {
        item(
            "正常",
            format!(
                "守护运行中 pid={daemon_pid} version={running_version} uptime={}s exe={daemon_exe}",
                if daemon_uptime_s >= 0 { daemon_uptime_s.to_string() } else { "?".into() }
            ),
        );
    } else {
        item("异常", format!("守护未运行 pidfile_pid={daemon_pid}（面板点重启守护，或看 daemon.stderr 尾部）"));
        roots.push("守护未运行：先看 daemon.stderr / daemon.log 尾部的退出原因".into());
    }
    // 1: 短命/死因含 crash/watchdog。uptime<180s 或未运行都查:
    // 日志尾 started 次数判 crash-loop, 死因分类给证据行。
    {
        let mut log_tail = String::new();
        for f in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
            log_tail.push_str(&tail_bytes(&crate::paths::data_path(&data, f), 200_000));
        }
        let (starts, bad_exits) = recent_crash_stats(&log_tail);
        let crash_loop = bad_exits >= 2;
        let (kind, evidence) = crate::panel::daemon_death_cause(&data);
        if !daemon_alive || (daemon_uptime_s >= 0 && daemon_uptime_s < 180) {
            let level = if kind == "crash" || kind == "watchdog_crash_loop" || crash_loop {
                "异常"
            } else if daemon_alive {
                "正常" // 刚开机首次成功启动不是短命
            } else {
                "异常"
            };
            item(
                level,
                format!(
                    "守护{}死因 kind={kind} 近10分钟启动 {starts} 次/短命退出 {bad_exits} 次{}证据: {}",
                    if daemon_alive { format!("刚启动(uptime={daemon_uptime_s}s)") } else { "未运行".into() },
                    if crash_loop { "（疑 crash-loop，watchdog 反复拉起）" } else { "" },
                    if evidence.is_empty() { "无（看 daemon.stderr/errors.txt）".into() } else { evidence }
                ),
            );
            if kind == "crash" || crash_loop {
                roots.push("守护 crash/短命循环：证据行即崩溃点，watchdog 拉起只是兜底不是修复".into());
            }
        }
    }
    // r220: 进程/文件智能清理结果 (state 文件, 守护周期清理落盘;
    // 本次 diag 调用已先跑一轮文件清理)。
    {
        let pc = kv(&read_text(&data.join("run/proc_cleanup.state")));
        let fc = kv(&read_text(&data.join("run/file_cleanup.state")));
        item(
            "正常",
            format!(
                "进程清理：上次清 {} 项（僵尸{} iptables{} restore{} 旧守护{} 一次性残留{}，在场僵尸{}；只清自家，Box/netd/系统不碰）",
                get(&pc, "total"), get(&pc, "zombies"), get(&pc, "iptables"),
                get(&pc, "restore"), get(&pc, "old_daemon"), get(&pc, "oneshot"),
                get(&pc, "zombies_seen")
            ),
        );
        item(
            "正常",
            format!(
                "文件清理：本次/上次清 {} 项 {} 字节（旧日志{} 临时{} 过期缓存{} 锁{}；用户名单/配置/AI学习/诊断包不删）",
                if cleaned_temps > 0 { cleaned_temps.to_string() } else { get(&fc, "total").to_string() },
                get(&fc, "bytes"), get(&fc, "logs"), get(&fc, "temp"),
                get(&fc, "cache"), get(&fc, "locks")
            ),
        );
    }
    // 4: PANEL_ACCENT 口径。已删键, config 残留只提示规范化清掉,
    // 不报缺键/异常; 面板 status 回 panel_accent=removed。
    {
        let cfg_text = read_text(&data.join("config"));
        let residue: Vec<&str> = ["PANEL_ACCENT", "MONET", "CAPTURE"]
            .iter()
            .filter(|k| cfg_text.lines().any(|l| l.starts_with(&format!("{k}="))))
            .copied()
            .collect();
        if residue.is_empty() {
            item("正常", "外观键口径：PANEL_ACCENT/MONET 已删键，config 无残留（不报缺键）".into());
        } else {
            item(
                "未知",
                format!("config 残留已删键 {}：下次配置规范化自动清掉，不影响功能，不要按缺键补回", residue.join("/")),
            );
        }
    }
    // 3: tools/core 首开慢看 panel.log 最近一轮耗时与最慢段
    {
        let plog = tail_bytes(&data.join("log/panel.log"), 65536);
        let last = |arg: &str| -> Option<(i64, String)> {
            plog.lines().rev().find(|l| l.contains(&format!("args={arg} "))).map(|l| {
                let ms = l
                    .split_whitespace()
                    .find_map(|f| f.strip_prefix("ms=").and_then(|v| v.parse::<i64>().ok()))
                    .unwrap_or(-1);
                let secs = l
                    .split_whitespace()
                    .find(|f| f.starts_with("secs_ms="))
                    .unwrap_or("")
                    .to_string();
                (ms, secs)
            })
        };
        for arg in ["core", "tools"] {
            if let Some((ms, secs)) = last(arg) {
                item(
                    if ms > 3000 { "异常" } else { "正常" },
                    format!("面板 {arg} 最近一轮 {ms}ms {secs}{}", if ms > 3000 { "（首开慢：看 secs_ms 最慢段，apps 多为标签同步解析）" } else { "" }),
                );
            }
        }
    }

    // ---- config / counts / lists ----
    let config = kv(&read_text(&data.join("config")));
    let enabled = get(&config, "ENABLED");
    let counts = kv(&read_text(&data.join("run/counts.env")));
    let disk_block = count_domains(&data.join("lists/blocklist.txt"));
    let disk_allow = count_domains(&data.join("lists/whitelist.txt"));
    let disk_wild_block = count_domains(&data.join("lists/block_wildcard.txt"));
    let rules_env_text = read_text(&data.join("run/rules.env"));
    let rules_meta_text = read_text(&data.join("run/rules.meta"));
    let rules_env = kv(&rules_env_text);
    let rules_failed: i64 = get(&rules_env, "failed").parse().unwrap_or(-1);
    if disk_block == 0 {
        item(
            "异常",
            format!(
                "拦截名单 0 条（whitelist={disk_allow} wild_block={disk_wild_block}）：不拦截。云端没拉下来或被清，见云端/出口两项"
            ),
        );
    } else if disk_block < 1000 {
        item("异常", format!("拦截名单只有 {disk_block} 条（正常 15 万级）：名单残缺，重新更新云端"));
    } else {
        item(
            "正常",
            format!("名单 block={disk_block} allow={disk_allow} wild_block={disk_wild_block} counts.env block={}", get(&counts, "block")),
        );
    }
    if enabled == "0" {
        item("未知", "总开关 ENABLED=0：模块已关闭，不拦截是预期行为".into());
    }
    // 2+9: 统计口径。自家探测(netcheck/self-check/测速/IP建表)
    // 的判定与真实流量同池计数, uid=0/root 行多为自家/系统代发;
    // 子层 doh/cname/svcb/ech 与主层重叠不可相加; date 非今天
    // 时 today_* 已过期(面板已归零标 stale)。
    {
        let bs_text = read_text(&data.join("run/blocked_stats"));
        let bs = kv(&bs_text);
        let total: i64 = get(&bs, "total").parse().unwrap_or(0);
        let judged: i64 = get(&bs, "judged").parse().unwrap_or(0);
        let layer_blocked: i64 = ["dns", "sni", "quic", "doh", "cname", "svcb", "ech"]
            .iter()
            .map(|l| get(&bs, &format!("layer_{l}_blocked")).parse::<i64>().unwrap_or(0))
            .sum();
        let (mut uid0_rows, mut uid0_n) = (0i64, 0i64);
        for line in bs_text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 && !f[0].contains('=') && f[3] == "0" {
                uid0_rows += 1;
                uid0_n += f[1].parse::<i64>().unwrap_or(0);
            }
        }
        let today = crate::tz::format_local(now)[..10].to_string();
        let stats_date = get(&bs, "date");
        if !stats_date.is_empty() && stats_date != today {
            item(
                "未知",
                format!("统计口径：blocked_stats date={stats_date} 非今天({today})，今日拦截/判定已过期，面板归零显示；守护跑起来后自动切新日"),
            );
        } else {
            item(
                if total > judged && judged > 0 { "未知" } else { "正常" },
                format!(
                    "统计口径：今日拦截 {total} 判定 {judged}{}；各层拦截和 {layer_blocked}（子层与主层重叠、不可相加，也不必等于总拦截）；无 uid 行 {uid0_rows} 个域名共 {uid0_n} 次（last_uid 缺失=uid 未知/系统代发/DNS 响应层，不等于自家建表扫描；builder 带 SO_MARK 不进队列，refresh 期 uid0 已豁免不记账）",
                    if total > judged && judged > 0 {
                        "，拦截>判定因域名直记只计拦截不计判定，拦截率封顶 100%"
                    } else {
                        ""
                    }
                ),
            );
        }
    }
    match rules_failed {
        0 => item("正常", "规则安装 rules.env failed=0".into()),
        // r111: rules.env/meta 空明确指向守护未启动（不是文件损坏）。
        -1 if !daemon_alive => item(
            "异常",
            format!(
                "rules.env/rules.meta {}（守护未启动、还没完成一轮 apply，守护起来后应生成；不是规则文件损坏）",
                if rules_env_text.trim().is_empty() && rules_meta_text.trim().is_empty() {
                    "均为空"
                } else {
                    "缺失/不可读"
                }
            ),
        ),
        -1 if daemon_uptime_s >= 120 => item(
            "异常",
            format!("守护已运行 {daemon_uptime_s}s 但 rules.env 仍缺失/为空（apply 没完成，看 daemon.log）"),
        ),
        -1 => item("未知", "rules.env 缺失/不可读（守护刚起、还没完成一轮 apply）".into()),
        n if matches!(get(&rules_env, "reason"), "applying" | "xtables_lock")
            && crate::sys::now_unix() - get(&rules_env, "at").parse::<i64>().unwrap_or(0) < 600 =>
        {
            // r175: apply 进行中/撞锁退避中不报安装失败
            item(
                "未知",
                format!("规则 apply 进行中 reason={}（xtables 锁争抢，退避后重试）", get(&rules_env, "reason")),
            );
        }
        n => {
            item(
                "异常",
                format!("规则安装失败 failed={n} reason={}（见 daemon.log iptables 行）", get(&rules_env, "reason")),
            );
            roots.push("iptables 规则安装失败：daemon.log 里搜 \"iptables\" 看哪条链/哪条规则".into());
        }
    }

    // ---- chains / hooks (live) ----
    // r169: v4/v6 分别判（旧版 v4||v6 即正常，v6 缺跳转/REJ 缺失/
    // NFQUEUE 残缺/链序被代理压住全漏报）。-S OUTPUT 一次拿跳转
    // 存在性+链序，-S 链拿 NFQUEUE 数。
    let proxy_marks = proxy_marks_from_config(get(&config, "PROXY_MARKS"));
    let chain_info = |bin: &str| -> (ChainInfo, Option<bool>, String) {
        let (mangle_out, mangle_ok) = run(bin, &["-w", "2", "-t", "mangle", "-S", "OUTPUT"]);
        let (filter_out, filter_ok) = run(bin, &["-w", "2", "-t", "filter", "-S", "OUTPUT"]);
        let (chain, _) = run(bin, &["-w", "2", "-t", "mangle", "-S", "NORA_ADBLOCK"]);
        let hook = output_has_jump(&mangle_out, "NORA_ADBLOCK");
        let order_bad = hook
            && crate::boxproxy::output_order_insert_pos(&mangle_out, &["NORA_ADBLOCK"], &proxy_marks)
                .is_some();
        (
            ChainInfo {
                readable: mangle_ok || !mangle_out.trim().is_empty(),
                hook,
                nfqueue_rules: chain_nfqueue_rules(&chain),
                order_bad,
            },
            if filter_ok || !filter_out.trim().is_empty() {
                Some(output_has_jump(&filter_out, "NORA_ADBLOCK_REJ"))
            } else {
                None
            },
            chain,
        )
    };
    let (chain4_info, rej_hook4, chain4) = chain_info("iptables");
    let (chain6_info, rej_hook6, chain6) = chain_info("ip6tables");
    let mangle_hook6 = chain6_info.hook;
    let chain4_rules = chain4.lines().filter(|l| l.starts_with("-A")).count();
    let chain6_rules = chain6.lines().filter(|l| l.starts_with("-A")).count();
    // v6 是否有真实流量面（默认路由+全局地址），链项与 IPv6 项共用。
    let (ip6_route_all, _) = run("ip", &["-6", "route", "show", "table", "all"]);
    let has_v6_default = ip6_route_all.lines().any(|l| l.starts_with("default"));
    let global6 = read_text(Path::new("/proc/net/if_inet6"))
        .lines()
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() >= 4 && f[3] == "00"
        })
        .count();
    let v6_expected = has_v6_default && global6 > 0;
    {
        let (verdict, reason) = chains_verdict(
            enabled != "0",
            daemon_alive,
            daemon_uptime_s,
            chain4_info,
            Some(chain6_info),
            rej_hook4,
            rej_hook6,
            v6_expected,
        );
        item(
            diag_level(verdict),
            format!("链判定：{reason} 链内规则 v4={chain4_rules} v6={chain6_rules}"),
        );
        if verdict == "warn" && daemon_alive {
            roots.push("链问题：守护在跑但跳转/REJ/NFQUEUE/链序有缺，apply 未完成或被外部清链（netd/厂商防火墙重刷），重启守护后仍在看 daemon.log ensure_hook 行".into());
        }
    }
    // r169: connmark 放行旁路项。计数 live 读 -L -v -x（与下方
    // iptables 计数 dump 同源），.status_slow.env 的
    // connmark_allow_hits 兜底（链计数读不到时）。SNI 包数只能
    // live 读链计数，慢缓存无此字段。
    {
        let (lv4, _) = run("iptables", &["-w", "2", "-t", "mangle", "-L", "NORA_ADBLOCK", "-v", "-n", "-x"]);
        let (lv6, _) = run("ip6tables", &["-w", "2", "-t", "mangle", "-L", "NORA_ADBLOCK", "-v", "-n", "-x"]);
        let (sni4, hits4, set4) = parse_sni_connmark(&lv4);
        let (sni6, hits6, set6) = parse_sni_connmark(&lv6);
        let live_readable = !lv4.trim().is_empty() || !lv6.trim().is_empty();
        let slow = kv(&read_text(&data.join("run/.status_slow.env")));
        let slow_hits: Option<i64> = get(&slow, "connmark_allow_hits").parse().ok();
        let (sni_pkts, hits, set_hits) = if live_readable {
            (Some(sni4 + sni6), Some(hits4 + hits6), Some(set4 + set6))
        } else {
            (None, slow_hits, None)
        };
        let connbytes_on_chain = lv4.contains("connbytes") || lv6.contains("connbytes");
        let (verdict, reason) = bypass_verdict(
            enabled != "0",
            daemon_alive,
            daemon_uptime_s,
            sni_pkts,
            hits,
            connbytes_on_chain,
            set_hits,
        );
        item(diag_level(verdict), format!("connmark 旁路：{reason}"));
        if verdict == "warn" {
            roots.push("connmark 旁路未生效：SNI 放行连接每包进队列判定（卡顿形态），看 iptables-counts.txt 里 connmark RETURN 行与链尾 CONNMARK 存位规则".into());
        }
    }

    // ---- NFQUEUE bindings ----
    let nfq = read_text(Path::new("/proc/net/netfilter/nfnetlink_queue"));
    let mut bound: Vec<(u32, i64)> = Vec::new();
    for line in nfq.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 {
            if let (Ok(q), Ok(peer)) = (f[0].parse::<u32>(), f[1].parse::<i64>()) {
                bound.push((q, peer));
            }
        }
    }
    // r97: nfnetlink_queue 第二列是 netlink portid 不是 pid:
    // 守护每队列一 socket, 首个 portid=pid, 其余内核随机分配
    // (真机 1/2/3 peer 为大随机数)。旧版要求 peer 全=pid 恒误报
    // 未绑。判据: 0/1/2/3 四队列都在且 peer!=0 即已绑。
    let ours: Vec<u32> = bound
        .iter()
        .filter(|(q, peer)| *q <= 3 && *peer != 0)
        .map(|(q, _)| *q)
        .collect();
    if daemon_alive && ours.len() >= 4 {
        item("正常", format!("NFQUEUE 已绑队列 {ours:?}（portid 非 pid，队列齐全）"));
    } else if daemon_alive && daemon_uptime_s >= 0 && daemon_uptime_s < 120 {
        item(
            "未知",
            format!("NFQUEUE 守护队列未绑（已绑 {bound:?}），守护 uptime={daemon_uptime_s}s 可能还在启动"),
        );
    } else if daemon_alive {
        item(
            "异常",
            format!("NFQUEUE 守护队列未绑（系统已绑 {bound:?}，期望 0/1/2/3 四队列齐全）：包进队列无人判定（queue-bypass 放行）"),
        );
        roots.push("队列未绑：守护卡在 apply 或 open_queue 失败，看 daemon.log".into());
    } else if enabled == "0" {
        item(
            "正常",
            format!("NFQUEUE ours=[] 期望 0/1/2/3 未绑（总开关 ENABLED=0，预期行为）；系统已绑 {bound:?} 是别的进程的队列"),
        );
    } else {
        // r111: 只有别人的队列（如 90/91）时明确 ours 空、记异常，
        // 不再记未知让人误以为守护队列在。
        let others: Vec<(u32, i64)> = bound.iter().copied().filter(|(q, _)| *q > 3).collect();
        item(
            "异常",
            if others.is_empty() {
                format!("NFQUEUE ours=[] 期望 0/1/2/3 未绑（守护未运行，无人判定）；系统已绑 {bound:?}")
            } else {
                format!(
                    "NFQUEUE ours=[] 期望 0/1/2/3 未绑（守护未运行，无人判定）；系统已绑 {bound:?} 中 {others:?} 是别的进程的队列、不是守护的"
                )
            },
        );
    }

    // 12: queue 丢包含 2(QUIC)/3(DNSResp)。列序 queue peer total
    // copy_mode copy_range queue_dropped user_dropped id; 丢包=f[5]+f[6]
    // (r136 修: 旧版漏 copy_mode, 把 copy_range 4096/16384 当丢包)。
    // queue-bypass 下丢包=该包 fail-open 放行。
    {
        let names = ["0 DNS", "1 SNI", "2 QUIC", "3 DNSResp"];
        let mut drops: Vec<(u32, i64, i64)> = Vec::new();
        for line in nfq.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 7 {
                if let Ok(q) = f[0].parse::<u32>() {
                    if q <= 3 {
                        drops.push((
                            q,
                            f[5].parse().unwrap_or(0),
                            f[6].parse().unwrap_or(0),
                        ));
                    }
                }
            }
        }
        drops.sort();
        let total_drops: i64 = drops.iter().map(|(_, a, b)| a + b).sum();
        let detail = drops
            .iter()
            .map(|(q, a, b)| format!("{} queue_dropped={a} user_dropped={b}", names[*q as usize]))
            .collect::<Vec<_>>()
            .join("; ");
        if drops.is_empty() {
            item("未知", "NFQUEUE 丢包：无队列绑定记录，丢包无从统计".into());
        } else if total_drops > 0 {
            item(
                "异常",
                format!("NFQUEUE 丢包共 {total_drops}（{detail}）：丢包走 queue-bypass 放行，queue2/3 丢包=QUIC/DNS 响应漏判，多为守护忙不过来/队列满"),
            );
            roots.push("队列丢包漏判：看守护 CPU 与 queue_total 积压，queue2/3 也在统计内".into());
        } else {
            item("正常", format!("NFQUEUE 丢包 0（{detail}）"));
        }
    }

    // ---- cloud ----
    let cloud = kv(&read_text(&data.join("run/cloud_status.txt")));
    let progress = kv(&read_text(&data.join("run/cloud_progress.txt")));
    let cloud_status = get(&cloud, "status").to_string();
    let cloud_error = get(&cloud, "error").to_string();
    let running_pid: i64 = get(&cloud, "running_pid").parse().unwrap_or(0);
    let running_ts: i64 = get(&cloud, "running_ts").parse().unwrap_or(0);
    let running_age = if running_ts > 0 { now - running_ts } else { -1 };
    match cloud_status.as_str() {
        "ok" => {
            // r169: ok 还要看新鲜度，last_success_ts 超过
            // 2*interval+6h 说明自动更新长期没再成功。
            let interval_h: i64 = get(&config, "CLOUD_INTERVAL_HOURS")
                .parse()
                .unwrap_or(12);
            let last_ts: i64 = get(&cloud, "last_success_ts").parse().unwrap_or(0);
            match cloud_stale_age("ok", last_ts, now, interval_h) {
                Some(age) => {
                    item(
                        "异常",
                        format!(
                            "云端 ok 但已陈旧：last_success={} 距今 {}h（interval={}h，阈值 2*interval+6h），自动更新长期没再成功 cloud_block={} disk_block={}",
                            get(&cloud, "last_success"),
                            age / 3600,
                            interval_h.clamp(1, 720),
                            get(&cloud, "cloud_block"),
                            get(&cloud, "disk_block")
                        ),
                    );
                    roots.push("云端名单陈旧：自动更新没再成功，看 cloud.txt/daemon.log 最近一轮更新失败原因".into());
                }
                None => item(
                    "正常",
                    format!(
                        "云端 ok 更新于 {} cloud_block={} disk_block={}",
                        get(&cloud, "last_success"),
                        get(&cloud, "cloud_block"),
                        get(&cloud, "disk_block")
                    ),
                ),
            }
        }
        "partial" => item("未知", format!("云端 partial：{cloud_error}（白名单沿用旧份）")),
        "running" => {
            if running_pid > 0 && !pid_alive(running_pid) {
                item(
                    "异常",
                    format!(
                        "云端 running 卡死：running_pid={running_pid} 已退出，开始于 {}（{}s 前），progress phase={}。r87 ensure/update 入口会自动回收为 fail 并可重试",
                        get(&cloud, "running_since"),
                        running_age,
                        get(&progress, "phase")
                    ),
                );
                roots.push("云端更新进程已死但状态停在 running：回收后重试更新".into());
            } else if running_age > 360 {
                item(
                    "异常",
                    format!("云端 running 已 {running_age}s（pid={running_pid} 还活着）：超过整轮预算+看门狗，应被终止，看 daemon.log watchdog 行"),
                );
                roots.push("云端更新疑似挂住：看门狗未生效或子进程挂死".into());
            } else {
                if disk_block == 0 {
                    roots.push("名单 0 条：云端首轮下载尚未完成（旧名单已弃用/无旧名单），等本轮完成或看 progress 来源与路线".into());
                }
                item(
                    "未知",
                    format!(
                        "云端更新进行中 pid={running_pid} 已 {running_age}s progress phase={} error={}",
                        get(&progress, "phase"),
                        get(&progress, "error")
                    ),
                );
            }
        }
        "fail" => {
            // r111: error_kind/hint 空时从 error 文本推断填充。
            let (inf_kind, inf_hint) = infer_cloud_error(&cloud_error);
            let kind = {
                let k = get(&cloud, "error_kind");
                if k.is_empty() { inf_kind } else { k }
            };
            let hint = {
                let h = get(&cloud, "error_hint");
                if h.is_empty() { inf_hint } else { h }
            };
            item(
                "异常",
                format!(
                    "云端更新失败 kind={kind} error={cloud_error}（旧名单保留）hint={hint}"
                ),
            );
            if disk_block == 0 {
                roots.push("名单 0 条的直接原因：云端更新失败且无旧名单可用".into());
            }
        }
        "" => item("未知", "云端状态缺失（cloud_status.txt 不存在，从未更新或被清）".into()),
        other => item("未知", format!("云端状态 {other} error={cloud_error}")),
    }
    if get(&progress, "phase") == "fail" && cloud_status == "running" {
        item(
            "异常",
            format!(
                "cloud_progress 已 fail（{}）但 cloud_status 仍 running：收尾没落状态，属卡死形态",
                get(&progress, "error")
            ),
        );
    }

    // 5: 云端/磁盘差额解释; 11: 代理路线原因
    {
        let cloud_b: i64 = get(&cloud, "cloud_block").parse().unwrap_or(-1);
        if cloud_b >= 0 {
            let diff = disk_block as i64 - cloud_b;
            item(
                if cloud_status == "ok" || diff == 0 { "正常" } else { "未知" },
                format!(
                    "云端/磁盘差额：cloud_block={cloud_b} disk_block={disk_block} 差 {diff:+}（差额来自落盘后 ecom-guard 电商保险丝收窄/放行（block 剔除、allow/wild 并入），sync_ok 为 ecom 前口径，差额本身不等于更新失败；通配另计 {disk_wild_block}，status={cloud_status}）",
                ),
            );
        }
        let route_reason = crate::panel::cloud_route_reason(&cloud, get(&config, "CLOUD_SOURCE"));
        item(
            if get(&cloud, "proxy") == "proxy" && cloud_status == "fail" { "异常" } else { "正常" },
            format!("下载路线：{route_reason}（routes_tried={} attempts={}）", get(&cloud, "routes_tried"), get(&cloud, "attempts")),
        );
    }

    // ---- egress / network ----
    let egress = crate::fetch::egress_report();
    let plain_ok = egress
        .lines()
        .any(|l| l.contains("desc=plain SELF_MARK") && l.contains("udp4=ok"));
    let any_ok = egress.lines().any(|l| l.contains("udp4=ok") || l.contains("udp6=ok"));
    let chosen_line = egress
        .lines()
        .find(|l| l.starts_with("egress chosen"))
        .unwrap_or("")
        .to_string();
    if plain_ok {
        item("正常", format!("出口探针 plain SELF_MARK 可出网（{chosen_line}）"));
    } else if any_ok {
        item(
            "正常",
            format!("出口探针 plain 标记出不去、netd explicit 标记可出（策略路由设备，r87 已自动选）：{chosen_line}"),
        );
        if disk_block == 0 {
            roots.push(
                "根因指向：root socket 无 netd explicit netId 标记时被策略路由导向无默认路由的 main 表（ENETUNREACH），旧版 fetch 因此全线失败、名单 0 条；r87 fetch/curl 已带 explicit 标记，重新更新云端即可".into(),
            );
        }
    } else {
        item(
            "异常",
            "出口探针全灭：所有标记/绑接口都出不去（无网络、飞行模式、或策略路由无默认网络），云端下载必然失败".into(),
        );
        roots.push("无可用出口：先确认 WiFi/流量本身通，再更新云端".into());
    }
    let (ip_rule, _) = run("ip", &["rule", "show"]);
    let (ip_route, _) = run("ip", &["route", "show"]);
    let main_has_default = ip_route.lines().any(|l| l.starts_with("default"));
    if !main_has_default {
        // r109: policy routing is the Android norm; only flag it
        // when no egress works, otherwise it is not a problem.
        if plain_ok || any_ok {
            item("正常", "main 表无默认路由（Android 策略路由常态，出口探针可出网）".into());
        } else {
            item("异常", "main 表无默认路由且出口探针全灭：root 进程无可用出口，见 net.txt".into());
        }
    }
    // r168: captive 探测键实际值 (旧诊断不采集, WiFi 无互联网
    // 时无法定性 wifi-captive-fix 是否生效)。
    let mut captive_vals: Vec<(String, String)> = Vec::new();
    for k in [
        "captive_portal_mode",
        "captive_portal_use_https",
        "captive_portal_detection_enabled",
        "captive_portal_server",
        "captive_portal_http_url",
        "captive_portal_https_url",
        "captive_portal_fallback_url",
        "captive_portal_other_fallback_urls",
    ] {
        let (v, _) = run("settings", &["get", "global", k]);
        captive_vals.push((k.to_string(), v.trim().to_string()));
    }
    {
        let get_captive = |key: &str| {
            captive_vals
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        // r182: server=null 时取 http_url host (vivo 形态)
        let server_owned = captive_effective_server(
            get_captive("captive_portal_server"),
            get_captive("captive_portal_http_url"),
        );
        let server = server_owned.as_str();
        let captive_ips = crate::rules::load_captive_ips(&data).len();
        // r169: fix 开时 bypass IP=0 也记异常（旧版 server 对即
        // 正常，探测连接被 Box 接走照样报无互联网）。
        // r171: 再带 bypass MARK 命中数 (v4+v6), 命中=0 且跑够
        // 久记异常, 不再只看名单条数报正常。
        let fix_on = get(&config, "WIFI_CAPTIVE_FIX") != "0";
        let mark_hits = if fix_on && captive_ips > 0 {
            let mut h = 0u64;
            let mut read_ok = false;
            for bin in ["iptables", "ip6tables"] {
                let (out, ok) = run(bin, &["-w", "2", "-t", "mangle", "-L", "NORA_ADBLOCK", "-v", "-n", "-x"]);
                if ok {
                    read_ok = true;
                    h += parse_captive_mark_hits(&out);
                }
            }
            if read_ok { Some(h) } else { None }
        } else {
            None
        };
        // r195: Box 在不在决定 bypass 是否需要 (见 captive_verdict)
        let box_present = {
            let st = kv(&read_text(&data.join("run/boxproxy.state")));
            let slow = kv(&read_text(&data.join("run/.status_slow.env")));
            match (get(&st, "boxproxy"), get(&slow, "boxproxy")) {
                ("present", _) | (_, "present") => Some(true),
                ("absent", _) | (_, "absent") => Some(false),
                _ => None,
            }
        };
        let (verdict, reason) = captive_verdict(
            enabled != "0",
            fix_on,
            Some(server),
            captive_ips,
            daemon_uptime_s,
            mark_hits,
            box_present,
        );
        item(diag_level(verdict), format!("WiFi captive：{reason}"));
        if verdict == "warn" {
            roots.push("WiFi captive 修复未生效：探测服务器不对或 bypass IP 为空，WiFi 可能误报无互联网".into());
        }
    }
    let (pdm, _) = run("settings", &["get", "global", "private_dns_mode"]);
    let (pds, _) = run("settings", &["get", "global", "private_dns_specifier"]);
    let pdm = pdm.trim();
    let pds = pds.trim();
    if pdm == "opportunistic" && (pds.is_empty() || pds == "null") {
        item("正常", "私人 DNS 自动".into());
    } else if pdm.is_empty() {
        item("未知", "私人 DNS 值读不到".into());
    } else {
        item("异常", format!("私人 DNS mode={pdm} specifier={pds}（可能绕过/堵死 DNS 判定）"));
    }

    // r169: Box 项。present 但 exemptions off/模式 unknown 记
    // 异常（旧 SUMMARY 无此项，豁免没装也全正常）。
    {
        let st = kv(&read_text(&data.join("run/boxproxy.state")));
        let slow = kv(&read_text(&data.join("run/.status_slow.env")));
        let present = match (get(&st, "boxproxy"), get(&slow, "boxproxy")) {
            ("present", _) | (_, "present") => Some(true),
            ("absent", _) | (_, "absent") => Some(false),
            _ => None,
        };
        let mode = {
            let m = get(&st, "mode");
            if !m.is_empty() { m } else { get(&slow, "box_mode") }
        };
        let (verdict, reason) = box_verdict(enabled != "0", present, get(&st, "exemptions"), mode);
        // absent/未知且总开关开时也留一行说明，不假装查过没问题；
        // skip 映射未知。
        item(diag_level(verdict), format!("Box：{reason}"));
        if verdict == "warn" {
            roots.push("Box 豁免/模式异常：代理流量与自家判定互相干扰，看 boxproxy.state 的 mode/evidence".into());
        }
    }

    // 10: IPv6。有 v6 默认路由/全局地址却无 ip6 mangle 跳转 =
    // v6 流量绕过判定; 无 v6 网络时不拦截 v6 是常态不报异常。
    {
        // has_v6_default/global6/chain6_rules 已在链判定段算好
        // （Android 策略路由默认路由在 wlan0/rmnet_* 表不在 main，
        // 只查 main 必误报无 v6，r152 诊断 global=4 仍报无默认）。
        let udp6_ok = egress.lines().any(|l| l.contains("udp6=ok"));
        if has_v6_default && global6 > 0 {
            if mangle_hook6 {
                item(
                    "正常",
                    format!("IPv6：默认路由有、全局地址 {global6} 个、ip6 mangle 跳转已挂（链内规则 {chain6_rules}）、出口 udp6={}", if udp6_ok { "ok" } else { "fail" }),
                );
            } else if enabled == "0" {
                item("未知", "IPv6：有默认路由但总开关关，ip6 无跳转是预期".into());
            } else {
                item(
                    "异常",
                    format!("IPv6：有默认路由+全局地址 {global6} 个但 ip6 mangle 无 NORA_ADBLOCK 跳转，v6 流量绕过判定（链内规则 {chain6_rules}）"),
                );
                roots.push("IPv6 绕过：ip6tables 链未挂，重启守护；仍无看 daemon.log ip6tables 行".into());
            }
        } else {
            item(
                "正常",
                format!("IPv6：无默认路由或无全局地址（global={global6}），当前网络基本无 v6 流量，ip6 跳转={} 不构成绕过", mangle_hook6 as u8),
            );
        }
    }

    // ---- IP layer (r116: 档位2+清单有货+applied=0 不许假正常) ----
    {
        let mode = get(&config, "IPBLK_MODE").to_string();
        // 6: IP 刷新中状态(锁+pid 口径同面板 ipblk_refreshing)
        let (refreshing, refresh_age, refresh_pid, stale_lock) =
            crate::panel::ipblk_refresh_state(&data);
        if refreshing {
            item(
                "未知",
                format!("IP 层刷新中 pid={refresh_pid} 已 {refresh_age}s（建表分钟级预算，期间条数/时间不变是正常，面板按钮已禁用防重复触发）"),
            );
        } else if stale_lock {
            item(
                "未知",
                format!("IP 层刷新残留锁 pid={refresh_pid} 已死、锁龄 {refresh_age}s（本次诊断已清理，下次刷新可正常触发）"),
            );
        }
        let apply = kv(&read_text(&data.join("run/ipblk.apply")));
        let backend_kv = kv(&read_text(&data.join("run/ipblk.backend")));
        let applied: Option<i64> = get(&apply, "applied_total").parse().ok();
        let list_n = count_domains(&data.join("run/ipblock.list")) as i64;
        let apply_err = get(&apply, "apply_error").to_string();
        let state_class = get(&apply, "state_class").to_string();
        // r169: 清单塌陷（<2000）/refresh 大面积失败/applied=0
        // 一并判。refresh 证据读 last_refresh_*（restore 刷不掉），
        // 回退旧字段与 ipblk.log 尾 refresh 行（diag1511 清单
        // 1009 + queried=447 全败被 restore 刷成 queried=0 漏报）。
        let stats = parse_refresh_stats(
            &read_text(&data.join("run/ipblock.state")),
            &tail_bytes(&data.join("log/ipblk.log"), 100_000),
        );
        let (verdict, reason) = ipblk_verdict(
            enabled != "0",
            &mode,
            daemon_uptime_s,
            list_n,
            applied,
            &stats,
            refreshing,
        );
        if mode == "2" {
            // 刷新进行中 applied 可能暂 0，fail 降未知；塌陷/
            // refresh 失败是上一轮文件证据，照常报。
            let level = if refreshing && verdict == "fail" {
                "未知"
            } else {
                diag_level(verdict)
            };
            item(
                level,
                format!(
                    "IP 层：{reason} 后端={} state_class={}{}",
                    get(&backend_kv, "backend"),
                    if state_class.is_empty() { "?" } else { &state_class },
                    if apply_err.is_empty() {
                        String::new()
                    } else {
                        format!(" apply_error={apply_err}")
                    }
                ),
            );
            if verdict == "fail" && !refreshing {
                roots.push("IP 层未灌装：档位2+applied=0，根因见 ipblk.apply apply_error 与 ipblk.log".into());
            }
            if refresh_bad(&stats) {
                roots.push("IP 刷新 DNS 面被劫持/自拦：拦截域名解析全败、放行域名能成时多为 Box DNS 劫持或自家判定面，看 ipblk.net 与 ipblock.state 的 last_refresh_*".into());
            }
            if list_n > 0 && list_n < 2000 && enabled != "0" {
                roots.push("IP 清单塌陷：清单条数远低于正常万级，多为 refresh 大面积失败后刷小，看 last_refresh_note".into());
            }
        }
    }

    // ---- logs ----
    let mut daemon_log_tail = String::new();
    for f in ["daemon.log.3", "daemon.log.2", "daemon.log.1", "daemon.log"] {
        daemon_log_tail.push_str(&tail_bytes(&crate::paths::data_path(&data, f), 200_000));
    }
    let daemon_errs_all = error_lines(&daemon_log_tail);
    let probe_errs = daemon_errs_all.iter().filter(|l| l.contains("probe error:")).count();
    // cloud 最终 ok：途中的单线路失败已换线恢复，降正常说明，
    // 不进异常计数；errors.txt 仍全量保留这些行。
    let recovered_errs = daemon_errs_all
        .iter()
        .filter(|l| is_recovered_cloud_line(l, cloud_status == "ok"))
        .count();
    let daemon_errs: Vec<String> = daemon_errs_all
        .iter()
        .filter(|l| {
            !l.contains("probe error:")
                && !is_recovered_cloud_line(l, cloud_status == "ok")
        })
        .cloned()
        .collect();
    if probe_errs > 0 && cloud_status != "ok" {
        item("未知", format!("云端测速失败 {probe_errs} 条（probe error，见 errors.txt）：直连出口/线路不通时出现，代理路线或重试可恢复"));
    }
    if recovered_errs > 0 {
        item(
            "正常",
            format!("云端单线路失败 {recovered_errs} 条已恢复（cloud 最终 ok，换线成功；明细保留 errors.txt，不记异常）"),
        );
    }
    if daemon_errs.is_empty() {
        item(
            "正常",
            if recovered_errs > 0 {
                "daemon.log 除已恢复的云端单线路失败外无错误行".into()
            } else {
                "daemon.log 无错误行".into()
            },
        );
    } else {
        item(
            "异常",
            format!(
                "daemon.log 错误行 {} 条，最新：{}（全量见 errors.txt）",
                daemon_errs.len(),
                daemon_errs.last().cloned().unwrap_or_default()
            ),
        );
        if daemon_errs_all.iter().any(|l| l.contains("Network unreachable")) && disk_block == 0 && cloud_status == "fail" {
            roots.push("daemon.log 有 Network unreachable 且云端已失败：下载死在策略路由出口而非线路/域名".into());
        }
    }
    let stderr_tail = tail_bytes(&data.join("log/daemon.stderr"), 100_000);

    // ---- SUMMARY ----
    let mut summary = String::new();
    summary.push_str(&format!(
        "nora-adblockd 诊断摘要 {}（Rust diag）\n",
        crate::tz::format_local(now)
    ));
    summary.push_str(&format!(
        "版本 module={module_version} vc={module_vc} binary={} running={running_version} daemon_pid={daemon_pid}\n",
        crate::paths::DAEMON_VERSION
    ));
    summary.push_str(&format!(
        "root 模式 mode={} manager={} persistent={} reason={}\n",
        if root_mode.is_empty() { "?" } else { &root_mode },
        root_manager,
        get(&root_state, "root_persistent"),
        get(&root_state, "root_mode_reason")
    ));
    let (mut n_ok, mut n_bad, mut n_unknown) = (0, 0, 0);
    for it in &items {
        match it.level {
            "正常" => n_ok += 1,
            "异常" => n_bad += 1,
            _ => n_unknown += 1,
        }
        summary.push_str(&format!("[{}] {}\n", it.level, it.text));
    }
    if roots.is_empty() && n_bad > 0 {
        summary.push_str("根因指向：根因未分类，见上方异常项\n");
    } else if roots.is_empty() {
        summary.push_str("根因指向：无异常根因（未知项多为启动中/未启用，见上）\n");
    } else {
        for r in &roots {
            summary.push_str(&format!("根因指向：{r}\n"));
        }
    }
    summary.push_str(&format!("合计 正常={n_ok} 异常={n_bad} 未知={n_unknown}\n"));

    let Some(dir) = out_dir else {
        print!("{summary}");
        return 0;
    };
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("diag: create {}: {e}", dir.display());
        return 1;
    }
    let write = |name: &str, body: &str| {
        let _ = std::fs::write(dir.join(name), body);
    };
    write("SUMMARY.txt", &summary);

    // daemon.txt: process + state in one place
    let mut daemon_txt = String::new();
    daemon_txt.push_str(&format!(
        "pidfile={}\npid={daemon_pid}\nalive={}\nversion_running={running_version}\nversion_binary={}\nversion_module={module_version}\nversion_code={module_vc}\nuptime_s={daemon_uptime_s}\nexe={daemon_exe}\ncmdline={daemon_cmdline}\n",
        pidfile.trim(),
        daemon_alive as u8,
        crate::paths::DAEMON_VERSION
    ));
    for f in ["counts.env", "rules.env", "rules.meta", "root_mode.state", ".ksu_runtime", "boxproxy.state", "ipblk.apply", "ipblk.backend", "ipblk.ebpf.state", "ipblock.state", "ipblk.quicguard", "ipblk.net"] {
        let body = read_text(&crate::paths::data_path(&data, f));
        daemon_txt.push_str(&format!("== {f}\n{body}\n"));
        if (f == "rules.env" || f == "rules.meta") && body.trim().is_empty() {
            daemon_txt.push_str(&format!(
                "note: {f} empty — {}\n",
                if daemon_alive {
                    "daemon running but apply not finished yet"
                } else {
                    "daemon not started, generated after first apply"
                }
            ));
        }
    }
    daemon_txt.push_str(&format!(
        "disk_block={disk_block}\ndisk_allow={disk_allow}\ndisk_wild_block={disk_wild_block}\nconfig_enabled={enabled}\n"
    ));
    write("daemon.txt", &daemon_txt);

    // cloud.txt
    let mut cloud_txt = String::new();
    for f in ["cloud_status.txt", "cloud_progress.txt", "cloud_progress_block.txt", "cloud_progress_allow.txt", "rules_sync.state", ".src_last_ok"] {
        cloud_txt.push_str(&format!("== {f}\n{}\n", read_text(&crate::paths::data_path(&data, f))));
    }
    if cloud_status == "fail"
        && (get(&cloud, "error_kind").is_empty() || get(&cloud, "error_hint").is_empty())
    {
        let (inf_kind, inf_hint) = infer_cloud_error(&cloud_error);
        cloud_txt.push_str(&format!(
            "error_kind_inferred={inf_kind}\nerror_hint_inferred={inf_hint}\n"
        ));
    }
    cloud_txt.push_str(&format!(
        "running_pid={running_pid} alive={} running_age_s={running_age}\n== rule_sources.txt\n{}",
        pid_alive(running_pid) as u8,
        read_text(&data.join("lists/rule_sources.txt"))
    ));
    write("cloud.txt", &cloud_txt);

    // net.txt: policy routing + egress probes (the vivo lesson)
    let (ip_addr, _) = run("ip", &["addr"]);
    let (ip6_rule, _) = run("ip", &["-6", "rule", "show"]);
    let (ip6_route, _) = run("ip", &["-6", "route", "show"]);
    let mut net_txt = String::new();
    net_txt.push_str(&format!("private_dns_mode={pdm}\nprivate_dns_specifier={pds}\n"));
    for (k, v) in &captive_vals {
        net_txt.push_str(&format!("{k}={v}\n"));
    }
    net_txt.push_str(&format!(
        "captive_ips={}\n",
        crate::rules::load_captive_ips(&data)
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",")
    ));
    net_txt.push_str(&format!("== egress probes (UDP connect route lookup)\n{egress}"));
    net_txt.push_str(&format!("== ip rule\n{ip_rule}== ip -6 rule\n{ip6_rule}"));
    net_txt.push_str(&format!("== ip route\n{ip_route}== ip -6 route\n{ip6_route}"));
    // default route of each explicit-network table
    let (nets, defaults) = crate::fetch::parse_ip_rules(&ip_rule);
    net_txt.push_str(&format!("default_tables={defaults:?}\n"));
    for n in &nets {
        let (r, _) = run("ip", &["route", "show", "table", &n.table]);
        let (r6, _) = run("ip", &["-6", "route", "show", "table", &n.table]);
        net_txt.push_str(&format!(
            "== table {} (netId={} pref={})\n{r}{r6}",
            n.table, n.net_id, n.pref
        ));
    }
    net_txt.push_str(&format!("== ip addr\n{ip_addr}"));
    write("net.txt", &net_txt);

    // iptables.txt: OUTPUT hooks in BOTH tables + chains, v4/v6
    let mut ipt_txt = String::new();
    for (bin, fam) in [("iptables", "v4"), ("ip6tables", "v6")] {
        for (table, chain) in [
            ("mangle", "OUTPUT"),
            ("filter", "OUTPUT"),
            // r154: TPROXY/REDIRECT 特征在 PREROUTING + nat，
            // 不 dump 就看不出 Box 模式（diag 1948 只有 OUTPUT）
            ("mangle", "PREROUTING"),
            ("nat", "PREROUTING"),
            ("nat", "OUTPUT"),
            ("mangle", "INPUT"),
            ("mangle", "NORA_ADBLOCK"),
            ("mangle", "NORA_ADBLOCK_IN"),
            ("filter", "NORA_ADBLOCK_REJ"),
            ("filter", "NORA_AD_IP"),
            ("filter", "NORA_AD_IP6"),
            ("filter", "NORA_APP_UID"),
            ("filter", "NORA_APP_UID6"),
            // r171: Box 链本体。captive bypass mark 是否被
            // BOX_LOCAL 认、DNS 是否被 BOX_LOCAL/NAT_DNS_FORWARD
            // 劫走, 旧诊断只 dump 自家链完全看不到 (诊断 1600
            // bypass 命中却仍无互联网无法定性)。链不存在时
            // -S 报错文本照样落盘, 不误导。
            ("mangle", "BOX_LOCAL"),
            ("mangle", "BOX_EXTERNAL"),
            ("filter", "BOX_QUIC_OUTPUT"),
            ("nat", "NAT_DNS_FORWARD"),
            ("nat", "NAT_DNS_FORWARD6"),
        ] {
            // 跨族链不存在（v4 无 *_IP6、v6 无 *_IP），查了只报 No chain 误导
            if (fam == "v4" && chain.ends_with("6")) || (fam == "v6" && (chain == "NORA_AD_IP" || chain == "NORA_APP_UID" || chain == "NAT_DNS_FORWARD")) {
                continue;
            }
            let (out, _) = run(bin, &["-w", "2", "-t", table, "-S", chain]);
            ipt_txt.push_str(&format!("# {fam} {table} {chain}\n{out}"));
        }
    }
    write("iptables.txt", &ipt_txt);

    // r169: iptables-counts.txt：-L -v -n -x 精确计数版。-S 无
    // 计数，connmark 旁路/SNI 队列包数/REJ 命中定性全靠这里
    // （diag1511 connmark_allow_hits=0 无计数 dump 无法复核）。
    let mut ipt_counts = String::new();
    for (bin, fam) in [("iptables", "v4"), ("ip6tables", "v6")] {
        for (table, chain) in [
            ("mangle", "OUTPUT"),
            ("mangle", "NORA_ADBLOCK"),
            ("mangle", "NORA_ADBLOCK_IN"),
            ("filter", "OUTPUT"),
            ("filter", "NORA_ADBLOCK_REJ"),
            ("filter", if fam == "v6" { "NORA_AD_IP6" } else { "NORA_AD_IP" }),
            // r171: Box 链计数——bypass mark 包进 BOX_LOCAL 后
            // 是 RETURN 直连还是被 TPROXY, 靠这里的规则计数定性。
            ("mangle", "BOX_LOCAL"),
            ("mangle", "BOX_EXTERNAL"),
            ("filter", "BOX_QUIC_OUTPUT"),
        ] {
            let (out, _) = run(bin, &["-w", "2", "-t", table, "-L", chain, "-v", "-n", "-x"]);
            ipt_counts.push_str(&format!("# {fam} {table} {chain} (-L -v -n -x)\n{out}"));
        }
    }
    write("iptables-counts.txt", &ipt_counts);

    // queues.txt
    let others: Vec<(u32, i64)> = bound.iter().copied().filter(|(q, _)| *q > 3).collect();
    let mut queues_txt = format!(
        "expected queues 0,1,2,3 daemon_pid={daemon_pid} daemon_alive={} (nfnetlink_queue 2nd col is portid, not pid)\nbound={bound:?}\nours={ours:?}\nothers={others:?}{}\n== /proc/net/netfilter/nfnetlink_queue\n{nfq}",
        daemon_alive as u8,
        if ours.is_empty() && !others.is_empty() {
            " note=ours empty: bound queues above belong to other processes, daemon queues 0-3 unbound"
        } else if ours.is_empty() {
            " note=ours empty: daemon queues 0-3 unbound"
        } else {
            ""
        }
    );
    queues_txt.push_str("queue_drops_columns=queue peer queue_total copy_mode copy_range queue_dropped user_dropped id\n");
    // r124: 0-3 恒输出,未绑 bound=0 drops=unknown 不假 0
    for q in 0..=3u32 {
        if !bound.iter().any(|(b, _)| *b == q) {
            queues_txt.push_str(&format!("queue_{q}_bound=0 queue_{q}_drops=unknown\n"));
        }
    }
    for line in nfq.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 7 {
            if let Ok(q) = f[0].parse::<u32>() {
                if q <= 3 {
                    queues_txt.push_str(&format!(
                        "queue_{q}_drops={} queue_{q}_queue_dropped={} queue_{q}_user_dropped={}\n",
                        f[5].parse::<i64>().unwrap_or(0) + f[6].parse::<i64>().unwrap_or(0),
                        f[5],
                        f[6]
                    ));
                }
            }
        }
    }
    write("queues.txt", &queues_txt);
    write("nfnetlink_queue.txt", &nfq);

    // errors.txt + log tails
    let mut errors_txt = String::new();
    for (name, body) in [
        ("daemon.log", daemon_log_tail.clone()),
        ("daemon.stderr", stderr_tail.clone()),
        ("panel.log", tail_bytes(&data.join("log/panel.log"), 100_000)),
        ("install.log", tail_bytes(&data.join("log/install.log"), 100_000)),
        (".install-watch.log", tail_bytes(&data.join("log/.install-watch.log"), 100_000)),
        (".install-sweep.log", tail_bytes(&data.join("log/.install-sweep.log"), 10_000)),
        ("update-rules.log", tail_bytes(&data.join("log/update-rules.log"), 100_000)),
        ("ipblock.log", tail_bytes(&data.join("log/ipblock.log"), 100_000)),
        ("ipblk.log", tail_bytes(&data.join("log/ipblk.log"), 100_000)),
    ] {
        let errs = error_lines(&body);
        errors_txt.push_str(&format!("== {name} errors={}\n", errs.len()));
        for l in errs.iter().rev().take(20).rev() {
            errors_txt.push_str(l);
            errors_txt.push('\n');
        }
        // r136: 缺失文件标注不存在, 不与空文件混淆 (install.log 等)
        let body = if body.is_empty() && !crate::paths::data_path(&data, name).exists() {
            "(文件不存在)\n".to_string()
        } else {
            body
        };
        write(&format!("{name}.tail"), &body);
    }
    write("errors.txt", &errors_txt);
    write("blocked.log.tail", &tail_bytes(&data.join("log/blocked.log"), 200_000));
    // r219: AI 自学习统计进诊断 (小文件, 不带全量条目)。
    write("learnai.stats", &read_text(&data.join("run/learnai.stats")));

    // env.txt
    let (uname, _) = run("uname", &["-a"]);
    let mut env_txt = format!(
        "date={} epoch={now}\nuid={}\nPATH={}\nuname={}",
        crate::tz::format_local(now),
        unsafe { crate::sys::getuid() },
        std::env::var("PATH").unwrap_or_default(),
        uname
    );
    // 打包/sha256 自研全 Rust（archive.rs），不再需要外部
    // tar/gzip/sha256sum/curl/wget；只探测读系统状态的工具。
    env_txt.push_str("archive=self-rust (ustar tar+gzip+sha256 built-in)\n");
    for tool in ["iptables", "ip6tables", "ip", "ipset"] {
        let (p, ok) = run("sh", &["-c", &format!("command -v {tool}")]);
        env_txt.push_str(&format!("{tool}={}\n", if ok { p.trim() } else { "MISSING" }));
    }
    for prop in ["ro.build.version.release", "ro.build.version.sdk", "ro.product.model", "ro.build.fingerprint", "persist.sys.timezone"] {
        let (v, _) = run("getprop", &[prop]);
        env_txt.push_str(&format!("{prop}={}\n", v.trim()));
    }
    write("env.txt", &env_txt);
    write("uname.txt", &uname);
    write("module.prop", &module_prop);
    write("config", &read_text(&data.join("config")));
    write("counts.env", &read_text(&data.join("run/counts.env")));
    write("rules.env", &read_text(&data.join("run/rules.env")));
    write("rules.meta", &read_text(&data.join("run/rules.meta")));
    if with_lists {
        for f in ["user_blocklist.txt", "user_whitelist.txt", "conn.log", "block_observe.tsv"] {
            write(f, &tail_bytes(&crate::paths::data_path(&data, f), 300_000));
        }
    }
    // dirs listing (names+sizes only)
    let mut dirs_txt = String::new();
    for d in [data.clone(), data.join("lists"), data.join("run"), data.join("log"), PathBuf::from("/data/adb/modules"), PathBuf::from("/data/adb/modules_update")] {
        dirs_txt.push_str(&format!("== {}\n", d.display()));
        if let Ok(entries) = std::fs::read_dir(&d) {
            let mut rows: Vec<String> = entries
                .flatten()
                .map(|e| {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    format!("{} {}", size, e.file_name().to_string_lossy())
                })
                .collect();
            rows.sort();
            for r in rows {
                dirs_txt.push_str(&r);
                dirs_txt.push('\n');
            }
        }
    }
    write("dirs.txt", &dirs_txt);
    println!("ok:{}", dir.join("SUMMARY.txt").display());
    0
}
