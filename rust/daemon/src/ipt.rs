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
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

pub const CMD_TIMEOUT: Duration = Duration::from_secs(5);
static APPLY_MU: Mutex<()> = Mutex::new(());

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
fn exec_cmd(bin: &str, args: &[String], mode: u8) -> (Vec<u8>, Result<(), CmdError>) {
    let args = iptables_wait_args(bin, args);
    let mut cmd = Command::new(bin);
    cmd.args(&args).stdin(Stdio::null());
    match mode {
        0 => {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }
        1 => {
            cmd.stdout(Stdio::piped()).stderr(Stdio::null());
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
    let mut out = out_thread.take().and_then(|t| t.join().ok()).unwrap_or_default();
    if mode == 2 {
        if let Some(t) = err_thread.take() {
            if let Ok(b) = t.join() {
                out.extend(b);
            }
        }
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
    pub neg_dst: bool,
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
        let feats: [(&str, bool); 14] = [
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
            ("negated-dst", self.neg_dst),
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
            ("-j", "CONNMARK") if !c.connmark_target => return "connmark-target",
            ("-j", "MARK") if !c.mark_target => return "mark-target",
            ("-j", "REJECT") if !c.reject => return "reject",
            ("!", "-d") if !c.neg_dst => return "negated-dst",
            _ => {}
        }
    }
    ""
}

fn filter_unsupported_cmds(
    table: &str,
    cmds: Cmds,
    c: &FamilyCaps,
) -> (Cmds, usize, HashMap<&'static str, usize>) {
    let mut kept = Vec::with_capacity(cmds.len());
    let mut dropped = 0usize;
    let mut gaps: HashMap<&'static str, usize> = HashMap::new();
    for cmd in cmds {
        if cmd.len() >= 6 && cmd[3] == "-A" {
            let gap = rule_feature_gap(table, &cmd[5..], c);
            if !gap.is_empty() {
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
    let mut definitive = true;
    // (table, [(rule, field-index)]) — field set via match below.
    let mangle_feats: Vec<(Vec<String>, &str)> = vec![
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
        (s(&["-p", "udp", "!", "-d", "ff00::/8", "--dport", "5353", "-j", "RETURN"]), "neg_dst"),
    ];
    let filter_feats: Vec<(Vec<String>, &str)> = vec![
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
            _ => {}
        }
    }
    for (table, feats) in [("mangle", &mangle_feats), ("filter", &filter_feats)] {
        let (out, res) = exec_combined(bin, &s(&["-w", "-t", table, "-N", PROBE_CHAIN]));
        if let Err(e) = &res {
            if !chain_exists(bin, table, PROBE_CHAIN) {
                if unsupported_iptables_err(&out, e) {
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
            let mut args = s(&["-w", "-t", table, "-A", PROBE_CHAIN]);
            args.extend(rule.iter().cloned());
            let (out, res) = exec_combined(bin, &args);
            match res {
                Ok(()) => set_field(&mut caps, field, true),
                Err(e) if unsupported_iptables_err(&out, &e) => set_field(&mut caps, field, false),
                Err(_) => definitive = false,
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
static V6_CAPS: Mutex<Option<V6CapsState>> = Mutex::new(None);

pub fn caps_for_family(bin: &str) -> FamilyCaps {
    if basename(bin) != "ip6tables" {
        return all_family_caps();
    }
    {
        let guard = V6_CAPS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.as_ref() {
            if st.set && (st.definitive || crate::sys::mono_secs().saturating_sub(st.at_mono) < 300) {
                return st.caps;
            }
        }
    }
    let (caps, definitive) = probe_family_caps(bin);
    {
        let mut guard = V6_CAPS.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(V6CapsState {
            caps,
            at_mono: crate::sys::mono_secs(),
            definitive,
            set: true,
        });
    }
    let gaps = caps.degraded_names();
    if !gaps.is_empty() {
        crate::logf!(
            "ip6tables: unsupported feature(s) {} — IPv6 rules using them will be skipped (degraded, not counted as install failures); IPv6 traffic those rules would have judged is NOT filtered, IPv4 is unaffected",
            gaps.join(",")
        );
    } else if !definitive {
        crate::logf!("ip6tables: capability probe inconclusive (lock/timeout?) — assuming full support, will re-probe; failures keep counting meanwhile");
    }
    caps
}

pub fn caps_for_family_cached(bin: &str) -> FamilyCaps {
    if basename(bin) != "ip6tables" {
        return all_family_caps();
    }
    let guard = V6_CAPS.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(st) if st.set => st.caps,
        _ => all_family_caps(),
    }
}

fn ensure_chain(bin: &str, table: &str, chain: &str) -> bool {
    let mut last_out: Vec<u8> = Vec::new();
    let mut last_err = String::new();
    for attempt in 0..3u64 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(attempt * 300));
        }
        let (out, res) = exec_combined(bin, &s(&["-w", "-t", table, "-N", chain]));
        match res {
            Ok(()) => return true,
            Err(e) => {
                last_out = out;
                last_err = e.msg;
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

fn run_chain_set(bin: &str, table: &str, chain: &str, cmds: Cmds) -> i32 {
    if !ensure_chain(bin, table, chain) {
        return 1;
    }
    let rest: Cmds = if !cmds.is_empty() && cmds[0].len() >= 4 && cmds[0][3] == "-N" {
        cmds[1..].to_vec()
    } else {
        cmds
    };
    run_set(bin, &rest, false)
}

fn ensure_hook(bin: &str, table: &str, chain: &str, check: &Cmd, insert: &Cmd) -> bool {
    if run_cmd(bin, check).is_ok() {
        return true;
    }
    let mut last_out: Vec<u8> = Vec::new();
    let mut last_err = String::new();
    for attempt in 0..3u64 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(attempt * 300));
        }
        let (out, res) = exec_combined(bin, insert);
        match res {
            Ok(()) => return true,
            Err(e) => {
                last_out = out;
                last_err = e.msg;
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

pub fn write_rules_state(fail: i32, reason: &str) {
    let (ok, reason) = if fail == 0 { (1, "") } else { (0, reason) };
    let body = format!("ok={ok}\nfailed={fail}\nreason={reason}\nat={}\n", crate::sys::now_unix());
    let _ = crate::util::write_file_atomic(&crate::paths::data_dir().join("rules.env"), body.as_bytes());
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
    let _ = crate::util::write_file_atomic(&crate::paths::data_dir().join("rules.meta"), body.as_bytes());
}

pub fn apply_rules(cfg: &Config, uids: &[i32], box_present: bool) {
    let _guard = APPLY_MU.lock().unwrap_or_else(|e| e.into_inner());
    let bins = iptables_bins();
    if bins.is_empty() {
        crate::logf!("error: no iptables/ip6tables binary found — filtering is NOT active");
        write_rules_state(1, "missing_iptables");
        write_rules_meta(cfg, crate::sys::getpid_safe(), 1);
        return;
    }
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
        let mut fail = apply_family(bin, &cfg, uids, box_present, &app);
        if fail > 0 {
            crate::logf!(
                "iptables {}: {} rule check(s) failed after apply — rebuilding chains once",
                bin,
                fail
            );
            fail = apply_family(bin, &cfg, uids, box_present, &app);
        }
        total_fail += fail;
    }
    if total_fail > 0 && reason.is_empty() {
        reason = "install_failed";
    }
    write_rules_state(total_fail, reason);
    write_rules_meta(&cfg, crate::sys::getpid_safe(), total_fail);
}

fn apply_family(bin: &str, cfg: &Config, uids: &[i32], box_present: bool, app: &[AppRuleEntry]) -> i32 {
    let v6 = basename(bin) == "ip6tables";
    let caps = caps_for_family(bin);
    let mut fail = 0i32;
    let build = |table: &str, chain: &str, cmds: Cmds| -> i32 {
        if !caps.table_ok(table) {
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
        run_chain_set(bin, table, chain, kept)
    };
    fail += build("mangle", CHAIN_NAME, setup_commands_app(cfg, uids, box_present, v6, app));
    if need_reject_app(cfg, app) {
        fail += build("filter", REJECT_CHAIN_NAME, reject_commands_app(cfg, uids, box_present, v6, app));
    } else if caps.filter {
        run_set(bin, &reject_teardown_commands(), true);
    }
    if cfg.dns_filter {
        fail += build("mangle", CHAIN_NAME_IN, inbound_commands(cfg, v6));
    } else if caps.mangle {
        run_set(bin, &inbound_teardown_commands(), true);
    }
    if caps.mangle && !ensure_hook(bin, "mangle", CHAIN_NAME, &hook_check_command(), &hook_command()) {
        fail += 1;
    }
    if caps.mangle
        && cfg.dns_filter
        && !ensure_hook(bin, "mangle", CHAIN_NAME_IN, &inbound_hook_check_command(), &inbound_hook_command())
    {
        fail += 1;
    }
    if caps.filter
        && need_reject_app(cfg, app)
        && !ensure_hook(bin, "filter", REJECT_CHAIN_NAME, &reject_hook_check_command(), &reject_hook_command())
    {
        fail += 1;
    }
    fail += verify_rules_app(bin, cfg, app);
    fail
}

pub fn run_set(bin: &str, cmds: &[Cmd], quiet: bool) -> i32 {
    let mut fails = 0i32;
    let mut first: Option<(Cmd, String, Vec<u8>)> = None;
    for args in cmds {
        let (out, res) = exec_combined(bin, args);
        if let Err(e) = res {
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
    if !caps.filter || !caps.reject {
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
        want += QUIC_PORTS.len();
    }
    if cfg.doh_filter {
        want += load_doh_nets(v6).len() * (DOH_CIDR_TCP_PORTS.len() + DOH_CIDR_UDP_PORTS.len());
    }
    want
}

pub fn mangle_queue_want_caps(cfg: &Config, caps: &FamilyCaps) -> usize {
    if !caps.mangle || !caps.nfqueue_mangle {
        return 0;
    }
    let mut want = 0usize;
    if cfg.dns_filter {
        want += 3;
        if caps.neg_dst {
            want += 2;
        }
    }
    if cfg.sni_filter || cfg.doh_filter {
        want += SNI_PORTS.len();
    }
    if cfg.dot_filter {
        want += 1;
    }
    want
}

fn verify_rules_app(bin: &str, cfg: &Config, app: &[AppRuleEntry]) -> i32 {
    let caps = caps_for_family_cached(bin);
    let v6 = basename(bin) == "ip6tables";
    let mut fail = 0i32;
    let mut check = |table: &str, chain: &str, rule: &[String], fail: &mut i32| {
        if !rule_feature_gap(table, rule, &caps).is_empty() {
            return;
        }
        let mut args = s(&["-w", "-t", table, "-C", chain]);
        args.extend(rule.iter().cloned());
        let (out, res) = exec_combined(bin, &args);
        if let Err(e) = res {
            crate::logf!(
                "iptables {}: missing rule -t {} -C {} {} ({}): {}",
                bin,
                table,
                chain,
                rule.join(" "),
                e.msg,
                String::from_utf8_lossy(&out).trim()
            );
            *fail += 1;
        }
    };
    let queue_rule = |proto: &str, port: u16, queue: u16| -> Vec<String> {
        vec![
            "-p".into(), proto.into(), "--dport".into(), port.to_string(),
            "-j".into(), "NFQUEUE".into(), "--queue-num".into(), queue.to_string(),
            "--queue-bypass".into(),
        ]
    };
    if caps.mangle && (cfg.dns_filter || cfg.sni_filter || cfg.dot_filter || cfg.doh_filter) {
        let want = mangle_queue_want_caps(cfg, &caps);
        if cfg.dns_filter {
            check("mangle", CHAIN_NAME, &queue_rule("udp", 53, QUEUE_DNS), &mut fail);
            check("mangle", CHAIN_NAME, &queue_rule("tcp", 53, QUEUE_DNS), &mut fail);
            let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
            for port in ["5353", "5355"] {
                check(
                    "mangle",
                    CHAIN_NAME,
                    &s(&["-p", "udp", "!", "-d", mc, "--dport", port, "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"]),
                    &mut fail,
                );
                if port == "5353" {
                    check("mangle", CHAIN_NAME, &queue_rule("tcp", 5353, QUEUE_DNS), &mut fail);
                }
            }
        }
        if cfg.sni_filter || cfg.doh_filter {
            for port in SNI_PORTS {
                check("mangle", CHAIN_NAME, &queue_rule("tcp", *port, QUEUE_SNI), &mut fail);
            }
        }
        if cfg.dot_filter {
            check("mangle", CHAIN_NAME, &queue_rule("tcp", DOT_PORT, QUEUE_SNI), &mut fail);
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
                check(
                    "mangle",
                    CHAIN_NAME_IN,
                    &vec![
                        "-p".into(), "udp".into(), "!".into(), "-d".into(), mc.into(),
                        "--sport".into(), port.into(), "-j".into(), "NFQUEUE".into(),
                        "--queue-num".into(), QUEUE_DNS_RESP.to_string(), "--queue-bypass".into(),
                    ],
                    &mut fail,
                );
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
            for m in std::iter::once(SELF_MARK).chain(cfg.proxy_marks.iter().copied()) {
                if m == 0 {
                    continue;
                }
                check(
                    "mangle",
                    CHAIN_NAME,
                    &vec![
                        "-p".into(), "udp".into(), "--dport".into(), "53".into(),
                        "-m".into(), "mark".into(), "--mark".into(), format!("{m}/{m}"),
                        "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                        format!("{CONN_MARK_PROXY_DNS}/4294967295"),
                    ],
                    &mut fail,
                );
            }
            let want_in = if caps.nfqueue_mangle {
                1 + if caps.neg_dst { 2 } else { 0 }
            } else {
                0
            };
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
                for port in QUIC_PORTS {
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
            2 => {
                for port in QUIC_PORTS {
                    check("filter", REJECT_CHAIN_NAME, &queue_rule("udp", *port, QUEUE_QUIC), &mut fail);
                }
                if cfg.dot_filter {
                    check("filter", REJECT_CHAIN_NAME, &queue_rule("udp", DOT_PORT, QUEUE_QUIC), &mut fail);
                    check("filter", REJECT_CHAIN_NAME, &queue_rule("udp", DOQ_ALT_PORT, QUEUE_QUIC), &mut fail);
                }
            }
            _ => {}
        }
        if cfg.doh_filter {
            for cidr in load_doh_nets(v6) {
                check(
                    "filter",
                    REJECT_CHAIN_NAME,
                    &vec![
                        "-p".into(), "tcp".into(), "--dport".into(), "443".into(),
                        "-d".into(), cidr, "-j".into(), "REJECT".into(),
                    ],
                    &mut fail,
                );
            }
        }
        let (out, res) = exec_output(bin, &s(&["-w", "-t", "filter", "-S", REJECT_CHAIN_NAME]));
        match res {
            Err(e) => {
                crate::logf!("iptables {}: cannot list {} (filter): {}", bin, REJECT_CHAIN_NAME, e.msg);
                fail += 1;
            }
            Ok(()) => {
                let got = String::from_utf8_lossy(&out).matches("REJECT").count();
                if got < want {
                    crate::logf!(
                        "iptables {}: {} has {}/{} REJECT rules in filter table — chain build incomplete (external flush/delete or lock contention?)",
                        bin, REJECT_CHAIN_NAME, got, want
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
    let _guard = APPLY_MU.lock().unwrap_or_else(|e| e.into_inner());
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

pub fn chain_hooked(cfg: &Config) -> bool {
    let bins = iptables_bins();
    if bins.is_empty() {
        return false;
    }
    let app = crate::apprules::load_app_rule_entries(&crate::paths::data_dir());
    let queue_frag = |proto: &str, port: u16, queue: u16| -> Vec<String> {
        vec![
            format!("-p {proto} "),
            format!("--dport {port} "),
            "-j NFQUEUE".to_string(),
            format!("--queue-num {queue}"),
        ]
    };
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
            let Some(chain) = list("mangle", CHAIN_NAME) else { return false };
            if !app.is_empty()
                && caps.owner_mangle
                && caps.mark_target
                && !chain_listing_has(&chain, &["-j MARK".to_string()])
            {
                return false;
            }
            if caps.nfqueue_mangle && cfg.dns_filter && !chain_listing_has(&chain, &queue_frag("udp", 53, QUEUE_DNS)) {
                return false;
            }
            if caps.nfqueue_mangle && cfg.sni_filter && !chain_listing_has(&chain, &queue_frag("tcp", 443, QUEUE_SNI)) {
                return false;
            }
            if caps.nfqueue_mangle && cfg.dot_filter && !chain_listing_has(&chain, &queue_frag("tcp", DOT_PORT, QUEUE_SNI)) {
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
                    if caps.nfqueue_filter && !chain_listing_has(&rej, &queue_frag("udp", 443, QUEUE_QUIC)) {
                        return false;
                    }
                }
                1 => {
                    if caps.reject
                        && !chain_listing_has(
                            &rej,
                            &["-p udp ".to_string(), "--dport 443 ".to_string(), "-j REJECT".to_string()],
                        )
                    {
                        return false;
                    }
                }
                _ => {}
            }
            if rej.matches("REJECT").count()
                < reject_rule_want_caps(cfg, &app, basename(bin) == "ip6tables", &caps)
            {
                return false;
            }
        }
    }
    true
}

/// conntrack connmark flush (clearDecisionCaches): best-effort.
pub fn conntrack_delete_connmark(mark: u32) {
    let _ = exec_run(
        "conntrack",
        &vec!["-D".to_string(), "--mark".to_string(), format!("{mark}/4294967295")],
    );
}
