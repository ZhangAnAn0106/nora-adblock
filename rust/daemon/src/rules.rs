//! iptables rule generation, port of Go rules.go + doh.go.
//! Command lists are byte-identical to Go's generators (same order,
//! same args); the executor in ipt.rs runs them with "-w 5" injected.
use crate::config::{resolve_package_uids, Config};
use nora_adblock_engine::app::AppRuleMode;
use nora_adblock_engine::AppRuleEntry;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

pub const CHAIN_NAME: &str = "NORA_ADBLOCK";
pub const CHAIN_NAME_IN: &str = "NORA_ADBLOCK_IN";
pub const REJECT_CHAIN_NAME: &str = "NORA_ADBLOCK_REJ";

pub const QUEUE_DNS: u16 = 0;
pub const QUEUE_SNI: u16 = 1;
pub const QUEUE_QUIC: u16 = 2;
pub const QUEUE_DNS_RESP: u16 = 3;

pub const CONN_MARK_ALLOW: u32 = 0x4E520001;
pub const CONN_MARK_BLOCK: u32 = 0x4E520002;
pub const SELF_MARK: u32 = 0x4E520020;
pub const CONN_MARK_PROXY_DNS: u32 = 0x4E520003;
pub const CONN_MARK_APP_ALLOW_DNS: u32 = 0x4E520004;
pub const CONN_MARK_APP_BLOCK_DNS: u32 = 0x4E520005;
pub const EBPF_EXEMPT_MARK: u32 = 0x4E520010;
pub const APP_ALLOW_MARK: u32 = 0x00800000;
pub const APP_BLOCK_MARK: u32 = 0x00200000;
pub const APP_MARK_MASK: u32 = APP_ALLOW_MARK | APP_BLOCK_MARK;

pub const SNI_PORTS: &[u16] = &[
    443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128,
];
pub const QUIC_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096, 9443];
pub const DOH_CIDR_TCP_PORTS: &[u16] = &[80, 443, 853, 8443, 2053, 2083, 2087, 2096, 9443, 8080];
pub const DOH_CIDR_UDP_PORTS: &[u16] = &[443, 8443, 853, 784];
pub const DOT_PORT: u16 = 853;
pub const DOQ_ALT_PORT: u16 = 784;

pub fn is_plain_http_port(p: u16) -> bool {
    matches!(p, 80 | 8080 | 8888 | 8000 | 8081 | 9000 | 3128)
}
pub fn is_https_port(p: u16) -> bool {
    matches!(p, 443 | 8443 | 2053 | 2083 | 2087 | 2096 | 9443)
}
pub fn is_dot_port(p: u16) -> bool {
    p == DOT_PORT || p == DOQ_ALT_PORT
}
pub fn is_sni_port(p: u16) -> bool {
    SNI_PORTS.contains(&p)
}

pub type Cmd = Vec<String>;
pub type Cmds = Vec<Cmd>;

fn cmd(parts: &[&str]) -> Cmd {
    parts.iter().map(|s| s.to_string()).collect()
}

struct Adder {
    cmds: Cmds,
    table: &'static str,
    chain: &'static str,
}
impl Adder {
    fn add(&mut self, args: &[&str]) {
        let mut full = cmd(&["-w", "-t", self.table, "-A", self.chain]);
        full.extend(args.iter().map(|s| s.to_string()));
        self.cmds.push(full);
    }
    fn add_owned(&mut self, args: Vec<String>) {
        let mut full = cmd(&["-w", "-t", self.table, "-A", self.chain]);
        full.extend(args);
        self.cmds.push(full);
    }
}

fn mark_mask(m: u32) -> String {
    format!("{m}/{m}")
}
fn connmark_full(m: u32) -> String {
    format!("{m}/4294967295")
}

pub fn setup_commands_app(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
) -> Cmds {
    let mut a = Adder {
        cmds: vec![
            cmd(&["-w", "-t", "mangle", "-N", CHAIN_NAME]),
            cmd(&["-w", "-t", "mangle", "-F", CHAIN_NAME]),
        ],
        table: "mangle",
        chain: CHAIN_NAME,
    };
    let add_dns = |a: &mut Adder| {
        let q = QUEUE_DNS.to_string();
        a.add(&["-p", "udp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        a.add(&["-p", "tcp", "--dport", "53", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
        a.add(&["-p", "udp", "!", "-d", mc, "--dport", "5353", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        a.add(&["-p", "tcp", "--dport", "5353", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        a.add(&["-p", "udp", "!", "-d", mc, "--dport", "5355", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    };
    a.add(&["-o", "lo", "-j", "RETURN"]);
    if v6 {
        a.add(&["-d", "::1/128", "-j", "RETURN"]);
    } else {
        a.add(&["-d", "127.0.0.0/8", "-j", "RETURN"]);
    }
    a.add(&["-p", "udp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
    a.add(&["-p", "tcp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
    for m in std::iter::once(SELF_MARK).chain(cfg.proxy_marks.iter().copied()) {
        if m == 0 {
            continue;
        }
        let s = m.to_string();
        if cfg.dns_filter {
            for port in ["53", "5353", "5355"] {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--dport".into(), port.into(),
                    "-m".into(), "mark".into(), "--mark".into(), mark_mask(m),
                    "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                    connmark_full(CONN_MARK_PROXY_DNS),
                ]);
                let _ = &s;
            }
        }
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(m),
            "-j".into(), "RETURN".into(),
        ]);
    }
    for e in app {
        let mark = if e.mode == AppRuleMode::Block { APP_BLOCK_MARK } else { APP_ALLOW_MARK };
        a.add_owned(vec![
            "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
            "-j".into(), "MARK".into(), "--set-xmark".into(),
            format!("{mark}/{APP_MARK_MASK}"),
        ]);
    }
    if cfg.dns_filter && !app.is_empty() {
        for port in ["53", "5353", "5355"] {
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--dport".into(), port.into(),
                "-m".into(), "mark".into(), "--mark".into(),
                format!("{APP_ALLOW_MARK}/{APP_MARK_MASK}"),
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(CONN_MARK_APP_ALLOW_DNS),
            ]);
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--dport".into(), port.into(),
                "-m".into(), "mark".into(), "--mark".into(),
                format!("{APP_BLOCK_MARK}/{APP_MARK_MASK}"),
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(CONN_MARK_APP_BLOCK_DNS),
            ]);
        }
    }
    if cfg.dns_filter && cfg.dns_capture_root {
        add_dns(&mut a);
    }
    for uid in exempt_uids {
        if !box_present && *uid != 0 {
            continue;
        }
        a.add_owned(vec![
            "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
            "-j".into(), "RETURN".into(),
        ]);
    }
    let sni_like = cfg.sni_filter || cfg.doh_filter || cfg.dot_filter;
    if sni_like {
        if !app.is_empty() {
            a.add_owned(vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
                "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_BLOCK_MARK),
                "-j".into(), "RETURN".into(),
            ]);
        } else {
            a.add_owned(vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    if sni_like || cfg.quic_mode == 2 {
        if !app.is_empty() {
            a.add_owned(vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
                "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
                "-j".into(), "DROP".into(),
            ]);
        } else {
            a.add_owned(vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
                "-j".into(), "DROP".into(),
            ]);
        }
    }
    for uid in resolve_package_uids(&cfg.quic_exempt_pkgs) {
        for port in QUIC_PORTS {
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    if cfg.dns_filter && !cfg.dns_capture_root {
        add_dns(&mut a);
    }
    if cfg.sni_filter || cfg.doh_filter {
        for port in SNI_PORTS {
            a.add_owned(vec![
                "-p".into(), "tcp".into(), "--dport".into(), port.to_string(),
                "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                QUEUE_SNI.to_string(), "--queue-bypass".into(),
            ]);
        }
    }
    if cfg.dot_filter {
        a.add_owned(vec![
            "-p".into(), "tcp".into(), "--dport".into(), DOT_PORT.to_string(),
            "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
            QUEUE_SNI.to_string(), "--queue-bypass".into(),
        ]);
    }
    a.cmds
}

pub fn hook_command() -> Cmd {
    cmd(&["-w", "-t", "mangle", "-I", "OUTPUT", "1", "-j", CHAIN_NAME])
}
pub fn hook_check_command() -> Cmd {
    cmd(&["-w", "-t", "mangle", "-C", "OUTPUT", "-j", CHAIN_NAME])
}
pub fn teardown_commands() -> Cmds {
    vec![
        cmd(&["-w", "-t", "mangle", "-D", "OUTPUT", "-j", CHAIN_NAME]),
        cmd(&["-w", "-t", "mangle", "-F", CHAIN_NAME]),
        cmd(&["-w", "-t", "mangle", "-X", CHAIN_NAME]),
    ]
}

pub fn inbound_commands(cfg: &Config, v6: bool) -> Cmds {
    let mut a = Adder {
        cmds: vec![
            cmd(&["-w", "-t", "mangle", "-N", CHAIN_NAME_IN]),
            cmd(&["-w", "-t", "mangle", "-F", CHAIN_NAME_IN]),
        ],
        table: "mangle",
        chain: CHAIN_NAME_IN,
    };
    a.add(&["-i", "lo", "-j", "RETURN"]);
    if v6 {
        a.add(&["-s", "::1/128", "-j", "RETURN"]);
    } else {
        a.add(&["-s", "127.0.0.0/8", "-j", "RETURN"]);
    }
    a.add_owned(vec![
        "-m".into(), "connmark".into(), "--mark".into(),
        connmark_full(CONN_MARK_PROXY_DNS), "-j".into(), "RETURN".into(),
    ]);
    a.add_owned(vec![
        "-m".into(), "connmark".into(), "--mark".into(),
        connmark_full(CONN_MARK_APP_ALLOW_DNS), "-j".into(), "RETURN".into(),
    ]);
    a.add_owned(vec![
        "-m".into(), "connmark".into(), "--mark".into(),
        connmark_full(CONN_MARK_APP_BLOCK_DNS), "-j".into(), "DROP".into(),
    ]);
    for m in std::iter::once(SELF_MARK).chain(cfg.proxy_marks.iter().copied()) {
        if m == 0 {
            continue;
        }
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(m),
            "-j".into(), "RETURN".into(),
        ]);
    }
    let q = QUEUE_DNS_RESP.to_string();
    a.add(&["-p", "udp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
    a.add(&["-p", "udp", "!", "-d", mc, "--sport", "5353", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    a.add(&["-p", "udp", "!", "-d", mc, "--sport", "5355", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    a.cmds
}

pub fn inbound_hook_command() -> Cmd {
    cmd(&["-w", "-t", "mangle", "-I", "INPUT", "1", "-j", CHAIN_NAME_IN])
}
pub fn inbound_hook_check_command() -> Cmd {
    cmd(&["-w", "-t", "mangle", "-C", "INPUT", "-j", CHAIN_NAME_IN])
}
pub fn inbound_teardown_commands() -> Cmds {
    vec![
        cmd(&["-w", "-t", "mangle", "-D", "INPUT", "-j", CHAIN_NAME_IN]),
        cmd(&["-w", "-t", "mangle", "-F", CHAIN_NAME_IN]),
        cmd(&["-w", "-t", "mangle", "-X", CHAIN_NAME_IN]),
    ]
}

pub fn need_reject_app(cfg: &Config, app: &[AppRuleEntry]) -> bool {
    cfg.quic_mode == 1 || cfg.quic_mode == 2 || cfg.doh_filter || !app.is_empty()
}

pub fn reject_commands_app(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
) -> Cmds {
    let mut a = Adder {
        cmds: vec![
            cmd(&["-w", "-t", "filter", "-N", REJECT_CHAIN_NAME]),
            cmd(&["-w", "-t", "filter", "-F", REJECT_CHAIN_NAME]),
        ],
        table: "filter",
        chain: REJECT_CHAIN_NAME,
    };
    a.add(&["-o", "lo", "-j", "RETURN"]);
    for uid in exempt_uids {
        if !box_present && *uid != 0 {
            continue;
        }
        a.add_owned(vec![
            "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
            "-j".into(), "RETURN".into(),
        ]);
    }
    if !app.is_empty() {
        if cfg.quic_mode == 2 {
            let mut ports: Vec<u16> = QUIC_PORTS.to_vec();
            if cfg.dot_filter {
                ports.push(DOT_PORT);
                ports.push(DOQ_ALT_PORT);
            }
            for e in app {
                if e.mode != AppRuleMode::Allow {
                    continue;
                }
                for port in &ports {
                    a.add_owned(vec![
                        "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                        "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                        "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                        QUEUE_QUIC.to_string(), "--queue-bypass".into(),
                    ]);
                }
            }
            for port in &ports {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                    "-m".into(), "mark".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
                    "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                    QUEUE_QUIC.to_string(), "--queue-bypass".into(),
                ]);
            }
        }
        for e in app {
            if e.mode == AppRuleMode::Allow {
                a.add_owned(vec![
                    "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                    "-j".into(), "RETURN".into(),
                ]);
            }
        }
        for e in app {
            if e.mode != AppRuleMode::Block {
                continue;
            }
            for port in ["53", "5353", "5355"] {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--sport".into(), port.into(),
                    "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                    "-j".into(), "RETURN".into(),
                ]);
            }
        }
        for port in ["53", "5353", "5355"] {
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--sport".into(), port.into(),
                "-m".into(), "mark".into(), "--mark".into(), mark_mask(APP_BLOCK_MARK),
                "-j".into(), "RETURN".into(),
            ]);
        }
        for e in app {
            if e.mode == AppRuleMode::Block {
                a.add_owned(vec![
                    "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                    "-j".into(), "REJECT".into(),
                ]);
            }
        }
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(APP_BLOCK_MARK),
            "-j".into(), "REJECT".into(),
        ]);
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
            "-j".into(), "RETURN".into(),
        ]);
    }
    if cfg.doh_filter {
        for cidr in load_doh_nets(v6) {
            for port in DOH_CIDR_TCP_PORTS {
                a.add_owned(vec![
                    "-p".into(), "tcp".into(), "--dport".into(), port.to_string(),
                    "-d".into(), cidr.clone(), "-j".into(), "REJECT".into(),
                ]);
            }
            for port in DOH_CIDR_UDP_PORTS {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                    "-d".into(), cidr.clone(), "-j".into(), "REJECT".into(),
                ]);
            }
        }
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
            "-j".into(), "RETURN".into(),
        ]);
    }
    if cfg.quic_mode == 1 || cfg.quic_mode == 2 {
        for uid in resolve_package_uids(&cfg.quic_exempt_pkgs) {
            for port in QUIC_PORTS {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                    "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                    "-j".into(), "RETURN".into(),
                ]);
            }
            if cfg.quic_mode == 2 && cfg.dot_filter {
                for port in ["853", "784"] {
                    a.add_owned(vec![
                        "-p".into(), "udp".into(), "--dport".into(), port.into(),
                        "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                        "-j".into(), "RETURN".into(),
                    ]);
                }
            }
        }
    }
    if cfg.quic_mode == 2 {
        for port in QUIC_PORTS {
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                QUEUE_QUIC.to_string(), "--queue-bypass".into(),
            ]);
        }
        if cfg.dot_filter {
            for port in [DOT_PORT, DOQ_ALT_PORT] {
                a.add_owned(vec![
                    "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                    "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
                    QUEUE_QUIC.to_string(), "--queue-bypass".into(),
                ]);
            }
        }
    }
    if box_present {
        for m in &cfg.proxy_marks {
            if *m == 0 {
                continue;
            }
            a.add_owned(vec![
                "-m".into(), "mark".into(), "--mark".into(), mark_mask(*m),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    if cfg.quic_mode == 1 {
        for port in QUIC_PORTS {
            a.add_owned(vec![
                "-p".into(), "udp".into(), "--dport".into(), port.to_string(),
                "-j".into(), "REJECT".into(),
            ]);
        }
    }
    a.cmds
}

pub fn reject_hook_command() -> Cmd {
    cmd(&["-w", "-t", "filter", "-I", "OUTPUT", "1", "-j", REJECT_CHAIN_NAME])
}
pub fn reject_hook_check_command() -> Cmd {
    cmd(&["-w", "-t", "filter", "-C", "OUTPUT", "-j", REJECT_CHAIN_NAME])
}
pub fn reject_teardown_commands() -> Cmds {
    vec![
        cmd(&["-w", "-t", "filter", "-D", "OUTPUT", "-j", REJECT_CHAIN_NAME]),
        cmd(&["-w", "-t", "filter", "-F", REJECT_CHAIN_NAME]),
        cmd(&["-w", "-t", "filter", "-X", REJECT_CHAIN_NAME]),
    ]
}

#[derive(Clone, Debug)]
pub struct RuleCheck {
    pub table: String,
    pub chain: String,
    pub args: Vec<String>,
}
impl RuleCheck {
    pub fn render(&self) -> String {
        format!("-t {} -C {} {}", self.table, self.chain, self.args.join(" "))
    }
}

pub fn critical_rule_checks_app(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
) -> Vec<RuleCheck> {
    let mut out = Vec::new();
    let mut collect = |cmds: Cmds, out: &mut Vec<RuleCheck>| {
        for c in cmds {
            if c.len() < 6 || c[0] != "-w" || c[1] != "-t" || c[3] != "-A" {
                continue;
            }
            out.push(RuleCheck {
                table: c[2].clone(),
                chain: c[4].clone(),
                args: c[5..].to_vec(),
            });
        }
    };
    collect(setup_commands_app(cfg, exempt_uids, box_present, v6, app), &mut out);
    out.push(RuleCheck {
        table: "mangle".into(),
        chain: "OUTPUT".into(),
        args: vec!["-j".into(), CHAIN_NAME.into()],
    });
    if cfg.dns_filter {
        collect(inbound_commands(cfg, v6), &mut out);
        out.push(RuleCheck {
            table: "mangle".into(),
            chain: "INPUT".into(),
            args: vec!["-j".into(), CHAIN_NAME_IN.into()],
        });
    }
    if need_reject_app(cfg, app) {
        collect(reject_commands_app(cfg, exempt_uids, box_present, v6, app), &mut out);
        out.push(RuleCheck {
            table: "filter".into(),
            chain: "OUTPUT".into(),
            args: vec!["-j".into(), REJECT_CHAIN_NAME.into()],
        });
    }
    out
}

// ---- doh_nets.txt ----
static BAD_DOH_NET_SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn note_bad_doh_net(cidr: &str) {
    let mut guard = BAD_DOH_NET_SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let set = guard.get_or_insert_with(HashSet::new);
    let seen = set.contains(cidr);
    if set.len() < 256 {
        set.insert(cidr.to_string());
    }
    let suppress = seen || set.len() >= 256 && !set.contains(cidr);
    drop(guard);
    if !suppress {
        crate::logf!(
            "doh_nets.txt: ignoring {} (IPv4 needs /24-/32, IPv6 needs /64-/128, no unspecified/loopback/link-local/multicast)",
            crate::util::go_quote(cidr)
        );
    }
}

pub fn warn_bad_doh_nets() {
    load_doh_nets(false);
    load_doh_nets(true);
}

pub fn load_doh_nets(v6: bool) -> Vec<String> {
    let path = crate::paths::data_dir().join("doh_nets.txt");
    let Ok(body) = std::fs::read(&path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw in String::from_utf8_lossy(&body).lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        if fields[0] != "4" && fields[0] != "6" {
            note_bad_doh_net(fields[1]);
            continue;
        }
        let is_v6 = fields[0] == "6";
        if is_v6 != v6 {
            continue;
        }
        let cidr = fields[1];
        if !nora_adblock_engine::ipverdict::valid_doh_cidr(cidr, is_v6) {
            note_bad_doh_net(cidr);
            continue;
        }
        out.push(cidr.to_string());
    }
    out
}

// ---- doh_watch.log recorder ----
pub struct DohRecorder {
    path: PathBuf,
    last_at: Mutex<HashMap<String, i64>>,
}

impl DohRecorder {
    pub fn new(dir: &std::path::Path) -> Self {
        DohRecorder {
            path: dir.join("doh_watch.log"),
            last_at: Mutex::new(HashMap::new()),
        }
    }
    pub fn record(&self, name: &str, uid: u32) {
        let now = crate::sys::now_unix();
        let bucket = now.div_euclid(3600) * 3600;
        let key = format!("{name}|{bucket}");
        {
            let mut map = self.last_at.lock().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&key) {
                return;
            }
            map.insert(key.clone(), now);
            if map.len() > 2048 {
                map.retain(|_, t| now - *t <= 48 * 3600);
                if map.len() > 4096 {
                    map.clear();
                    map.insert(key, now);
                }
            }
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(&self.path) {
            let (y, mo, d, h, mi, _) = crate::tz::local_parts(now);
            let _ = writeln!(f, "{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} {name} {uid}");
            if let Ok(m) = f.metadata() {
                if m.len() > 256 * 1024 {
                    let _ = f.set_len(0);
                }
            }
        }
    }
}
