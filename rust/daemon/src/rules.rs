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
// r87: low 20 bits MUST stay clear (0x4E52xxxx had bit17 set) — they are Android netd's fwmark
// fields (netId 0..15, explicitlySelected 16, protectedFromVpn 17,
// permission 18..19). The old 0x...0020 set netId=32, a nonexistent
// network; on vivo (root uid routed to main, which has no default
// route) every fetch socket then failed ENETUNREACH and the cloud
// lists stayed 0. Socket marks are SELF_MARK | netd explicit mark
// (see fetch::egress_plan); chain rules match only these magic bits.
pub const SELF_MARK: u32 = 0x4E500000;
pub const CONN_MARK_PROXY_DNS: u32 = 0x4E520003;
pub const CONN_MARK_APP_ALLOW_DNS: u32 = 0x4E520004;
pub const CONN_MARK_APP_BLOCK_DNS: u32 = 0x4E520005;
// r216 诊断1550: grace 期放行连接专用 connmark。Box 核心迟到
// 插入全量劫持 (BOX_LOCAL 无条件打标/BOX_QUIC_OUTPUT 无条件
// REJECT), grace 期已建立的直连存量流被中途毒化 (抖音首开
// -20013)。grace 放行打此 mark, 链头 guard 清 proxy mark +
// ACCEPT 跳过 Box 劫持, 存量直连活到自然关闭; 新连接走代理。
pub const CONN_MARK_GRACE: u32 = 0x4E520006;
pub const APP_ALLOW_MARK: u32 = 0x00800000;
pub const APP_BLOCK_MARK: u32 = 0x00200000;
pub const APP_MARK_MASK: u32 = APP_ALLOW_MARK | APP_BLOCK_MARK;
// r167: SNI 放行判定临时 skb 位。真机 1445 诊断: 这台内核
// NFQA_CFG_F_CONNTRACK 不支持 (EOPNOTSUPP, CONFIG_NF_CONNTRACK
// 多半 =m), r165 队列打不开、守护退出、拦截为零。放行旁路
// 改走 verdict NFQA_MARK 置此位 (保留原 mark), 包继续走
// mangle 链尾的 CONNMARK --set-xmark 存 CONN_MARK_ALLOW,
// 再清此位; 后续包 connmark RETURN 不进队列。低 20 位与
// app/proxy 位都不撞。
pub const DECISION_ALLOW_MARK: u32 = 0x00400000;
// r168 WiFi 无法访问互联网: captive 探测连接被 Box TPROXY 接走后
// 探测失败 (关 Box 即消失, 历史实证)。探测域 IP 提前打 Box
// bypass mark (tun_bypass_mark) 并清 proxy fwmark 位, SYN 起就
// 直连 wlan0, 不进 Box。IP 由守护定期解析探测域落
// captive_ips.txt, 链重挂时读入。
// r171 诊断 1600: bypass MARK 真机命中 (v4 43 包/v6 3512 包),
// 链序也在 BOX_LOCAL 之前, WiFi 仍报无互联网——且旧链 captive
// 打标后紧跟 proxy-mark RETURN 出链, SNI 根本没判 (注释曾误称
// 照常): 探测 IP 与其它服务共 IP 时 (v6 3512 包远超探测量)
// 整段流量逃判定。现 captive mark 不再早 RETURN, 包继续进
// SNI/QUIC 队列判定 (探测域名本身在 judge_single/dns_decide
// 放行), verdict 保留 bypass 位出链给 BOX_LOCAL。BOX_LOCAL
// 是否真认 bypass mark 旧诊断没 dump, r171 起 diag 采集
// BOX_LOCAL/BOX_EXTERNAL/BOX_QUIC_OUTPUT 计数定性。
pub const CAPTIVE_BYPASS_MARK: u32 = 33554432;
pub const CAPTIVE_BYPASS_MASK: u32 = 50331648;
pub const CAPTIVE_DOMAINS: &[&str] = &[
    "conn1.oppomobile.com",
    "conn2.oppomobile.com",
    "connectivitycheck.coloros.com",
    "connectivitycheck.platform.hicloud.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
];

/// r168: 链里有没有 DoT 853 规则。r166 multiport 合并后形态是
/// --dports ...,853, 旧检测只认 --dport 853 恒误报 DoT 警告
/// (诊断 1457: 853 明明在 SNI multiport 里, 自检却 warn)。
pub fn chain_has_dot_rule(out: &str) -> bool {
    let toks: Vec<&str> = out.split_whitespace().collect();
    for w in toks.windows(2) {
        if w[0] == "--dport" && w[1] == "853" {
            return true;
        }
        if w[0] == "--dports" && w[1].split(',').any(|p| p == "853") {
            return true;
        }
    }
    false
}

/// r171: 探测域名判定放行 (含子域)。captive 打标包改走 SNI/QUIC
/// 队列后, 探测连接自己的 SNI/Host/DNS 名绝不能被名单拦下,
/// 否则修复本身制造无互联网; 共 IP 的其它域名照常判定。
pub fn is_captive_domain(name: &str) -> bool {
    // r200: 零分配 eq_ignore_ascii_case (旧版每包
    // to_ascii_lowercase 分配 String)。
    let n = name.trim_end_matches('.');
    CAPTIVE_DOMAINS.iter().any(|d| {
        n.eq_ignore_ascii_case(d)
            || (n.len() > d.len()
                && n.as_bytes()[n.len() - d.len() - 1] == b'.'
                && n[n.len() - d.len()..].eq_ignore_ascii_case(d))
    })
}

/// r171: captive IP 并集合并。探测域 DNS 轮转、系统解析与守护
/// 上游解析答案常不一致 (诊断 1600: conn1 v4 两 IP 零命中,
/// 实际探测走 180.163.151.162 与 v6 ::33), 只留最新一轮会把
/// 上一轮仍在用的 IP 删掉、探测又被 Box 接走。新解析优先,
/// 旧 IP 补位到上限, 结果排序落盘稳定。
pub fn merge_captive_ips(
    old: &[std::net::IpAddr],
    fresh: &[std::net::IpAddr],
    cap: usize,
) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for ip in fresh.iter().chain(old.iter()) {
        if out.len() >= cap {
            break;
        }
        if !out.contains(ip) {
            out.push(*ip);
        }
    }
    out.sort();
    out
}

pub fn load_captive_ips(dir: &std::path::Path) -> Vec<std::net::IpAddr> {
    let Ok(text) = std::fs::read_to_string(dir.join("lists/captive_ips.txt")) else {
        return Vec::new();
    };
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    for line in text.lines() {
        if let Ok(ip) = line.trim().parse::<std::net::IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if out.len() >= 32 {
            break;
        }
    }
    out
}

// r192: alt-https 扩表 (4433/4443/7443/8001/8082/8088/8090/
// 8444/8880/9001/9090/10080/10443): SDK 换常见 alt 口不再整段
// 绕过判定; port_rules 按 multiport 15 上限分片生成多条。
pub const SNI_PORTS: &[u16] = &[
    443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128,
    4433, 4443, 7443, 8001, 8082, 8088, 8090, 8444, 8880, 9001, 9090, 10080, 10443,
];
// r191: QUIC 补 8081/9000, 与 SNI alt-https 口径对齐 (旧表
// TCP 判、UDP 不判, 同端口换 QUIC 即绕过)。80/3128 是明文
// HTTP/代理口, QUIC 极少且误伤面大, 不加。
pub const QUIC_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096, 9443, 8080, 8888, 8000, 8081, 9000, 4433, 4443, 7443, 8001, 8082, 8088, 8090, 8444, 8880, 9001, 9090, 10080, 10443];
// r191: DoH 网段补 alt 端口 (TCP 缺 8888/8000/8081/9000,
// UDP 只剩 443/8443/853/784): 已知 DoH 解析器 IP 换 alt
// 端口即可绕过网段 REJECT。两表均 <=15 multiport 上限。
pub const DOH_CIDR_TCP_PORTS: &[u16] = &[80, 443, 853, 8443, 2053, 2083, 2087, 2096, 9443, 8080, 8888, 8000, 8081, 9000, 4433, 4443, 7443, 8001, 8082, 8088, 8090, 8444, 8880, 9001, 9090, 10080, 10443];
pub const DOH_CIDR_UDP_PORTS: &[u16] = &[443, 8443, 853, 784, 2053, 2083, 2087, 2096, 9443, 8080, 8888, 8000, 8081, 9000, 4433, 4443, 7443, 8001, 8082, 8088, 8090, 8444, 8880, 9001, 9090, 10080, 10443];
pub const DOT_PORT: u16 = 853;
pub const DOQ_ALT_PORT: u16 = 784;

pub fn is_plain_http_port(p: u16) -> bool {
    matches!(p, 80 | 8080 | 8888 | 8000 | 8081 | 9000 | 3128)
}
pub fn is_https_port(p: u16) -> bool {
    matches!(p, 443 | 8443 | 2053 | 2083 | 2087 | 2096 | 9443 | 8080 | 8888 | 8000 | 8081 | 9000 | 4433 | 4443 | 7443 | 8001 | 8082 | 8088 | 8090 | 8444 | 8880 | 9001 | 9090 | 10080 | 10443) // r191: ECH 兜底/IP 学习与 SNI alt 口对齐
}
pub fn is_dot_port(p: u16) -> bool {
    p == DOT_PORT || p == DOQ_ALT_PORT
}
pub fn is_sni_port(p: u16) -> bool {
    SNI_PORTS.contains(&p)
}

/// r200 ECH/IP 兜底端口门控: https alt 口认 sni 开关
/// (旧口径); 80/3128 明文/代理口认 sni||doh; 853 DoT
/// 认 dot; 784 DoQ 认 dot||doh (与 quic_judge_ports
/// 853/784 条件一致)。学习侧不扩 (见 daemon
/// learn_ip_verdict_judged: 80/853 不学习)。
/// r207: 收回 r202 表外端口兜底, 恢复显式端口表 (已知
/// alt 口保留); 表外一律 false, 53/123 恒 false——全端口
/// 嗅探只判能解的 SNI/Initial, 私有 UDP/TCP 载荷不再
/// 吃共 IP 学习误杀。
pub fn ech_fallback_port_ok(p: u16, cfg: &Config) -> bool {
    if is_https_port(p) {
        cfg.sni_filter
    } else if p == 80 || p == 3128 {
        cfg.sni_filter || cfg.doh_filter
    } else if p == DOT_PORT {
        cfg.dot_filter
    } else if p == DOQ_ALT_PORT {
        cfg.dot_filter || cfg.doh_filter
    } else {
        false
    }
}

/// r200 mode1 QUIC 拒绝端口集 = 判定集 (含 853/784,
/// dot||doh): 旧版 mode1 只拒 QUIC_PORTS, DoQ 换
/// UDP853/784 整段绕过。生成/豁免/校验四处同用本函数。
pub fn quic_reject_ports(cfg: &Config) -> Vec<u16> {
    quic_judge_ports(cfg)
}

/// QUIC 队列判定端口集 (生成/校验共用同一口径, 防整链重建):
/// QUIC alt-https 口 + DoT/DoQ 的 UDP 853/784。853/784 入队
/// 条件 dot||doh——只开 DoH 不开 DoT 时, 已知解析器换 UDP
/// 853/784 (DoQ) 仍须进队列判 SNI, 旧版只认 dot_filter 整段
/// 漏判。app 放行队列/豁免 RETURN/主队列三处同集。
pub fn quic_judge_ports(cfg: &Config) -> Vec<u16> {
    let mut ports: Vec<u16> = QUIC_PORTS.to_vec();
    if cfg.dot_filter || cfg.doh_filter {
        ports.push(DOT_PORT);
        ports.push(DOQ_ALT_PORT);
    }
    ports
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

// r166: multiport 合并同协议多端口规则。诊断 1347: REJ 链 DoH 网段
// 44 网段 x 14 端口 = 616 条逐包顺序遍历, mangle SNI 14 条、QUIC
// 10 条同理。xt_multiport 探测通过才合并 (ipt.rs caps), 不支持
// 回退逐端口旧形态, 判定口径不变。multiport 上限 15 端口。
pub fn port_rule_count(n: usize, multiport: bool) -> usize {
    if multiport && n > 1 { n.div_ceil(15) } else { n }
}

pub fn join_ports(ports: &[u16]) -> String {
    ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")
}

/// 生成一组端口规则参数: multiport 时一条 --dports, 否则逐端口。
/// extra 为端口匹配之后、-j 之前的参数 (owner/mark/-d 等),
/// tail 为 -j 起的目标参数。
fn port_rules(
    proto: &str,
    ports: &[u16],
    multiport: bool,
    extra: &[String],
    tail: &[String],
) -> Vec<Vec<String>> {
    let mk = |port_args: Vec<String>| {
        let mut v = vec!["-p".to_string(), proto.to_string()];
        v.extend(port_args);
        v.extend(extra.iter().cloned());
        v.extend(tail.iter().cloned());
        v
    };
    if multiport && ports.len() > 1 {
        // r192: multiport 上限 15, 超限分片多条 (生成/校验同分片)
        ports
            .chunks(15)
            .map(|chunk| {
                mk(vec![
                    "-m".into(), "multiport".into(), "--dports".into(), join_ports(chunk),
                ])
            })
            .collect()
    } else {
        ports
            .iter()
            .map(|port| mk(vec!["--dport".into(), port.to_string()]))
            .collect()
    }
}

fn queue_tail(queue: u16) -> Vec<String> {
    vec![
        "-j".into(), "NFQUEUE".into(), "--queue-num".into(),
        queue.to_string(), "--queue-bypass".into(),
    ]
}

// r170 xt_connbytes 包数限制: connmark 放行旁路在这台内核实测
// 不生效 (诊断 1511/1531: connmark RETURN 与链尾 CONNMARK 存位
// 均为 0, SNI 队列 ~550 包/s), app 每包 TCP443/UDP443 进
// NFQUEUE 用户态判定后才 TPROXY 给 Box, 拖慢代理。队列规则加
// connbytes 只判连接前 N 包 (original 方向), 之后 1-RTT
// 数据包/ACK 不进队列。取舍: 同四元组连接复用 (conntrack 未
// 过期时新 Initial/ClientHello 若落在 N 包之后) 可能漏判该
// 连接的 SNI/QUIC, 换来数据面不再每包进用户态; DNS 层判定
// 不受影响。探测门控 (ipt.rs caps), 不支持回退无限制旧形态。
// r171 诊断 1600: 限包后 SNI 队列 9652 包/669s (~14 包/s)、
// QUIC 297 包, 队列负载远低于拖慢线; 而 connbytes 数的是
// original 全部包 (纯 ACK/重传也算), ClientHello 分片
// (PQ 密钥份额后 hello 常 2KB+, 2-3 段) + SYN/ACK/重传在
// 弱网下可能吃满 16 包还没判完 (NeedMore 放行等后续包,
// 超限后后续包不再进队列 = 漏拦)。SNI 16->24、QUIC 12->16
// (Initial 分片 hello + Retry + 重传), 成本仍是每连接至多
// 多 8/4 包进队列, 按 1600 队列量可忽略。
pub const SNI_QUEUE_CONN_PACKETS: u32 = 24;
pub const QUIC_QUEUE_CONN_PACKETS: u32 = 16;

pub fn connbytes_extra(packets: u32) -> Vec<String> {
    vec![
        "-m".into(), "connbytes".into(), "--connbytes".into(),
        format!("0:{packets}"), "--connbytes-dir".into(),
        "original".into(), "--connbytes-mode".into(), "packets".into(),
    ]
}

/// r202 全端口 TCP 嗅探规则 (表外端口 TLS/HTTP 不再整段绕过):
/// connbytes 可用时全端口只判连接前 24 包 (排除 DNS 口);
/// 不可用 (vivo) 时 xt_string 内核预筛 ClientHello 记录头
/// 16 03 01/03, 只把疑似 hello 的包送队列, 不每包进用户态;
/// 两者都不可用回空 (维持端口表, 不硬撑每包入队)。
pub fn allport_tcp_rules(connbytes: bool, string_match: bool, multiport: bool) -> Vec<Vec<String>> {
    if connbytes {
        let mut v = vec!["-p".to_string(), "tcp".to_string()];
        if multiport {
            v.extend(["-m".into(), "multiport".into(), "!".into(),
                      "--dports".into(), "53,5353,5355".into()]);
        } else {
            v.extend(["!".into(), "--dport".into(), "53".into()]);
        }
        v.extend(connbytes_extra(SNI_QUEUE_CONN_PACKETS));
        v.extend(queue_tail(QUEUE_SNI));
        vec![v]
    } else if string_match {
        ["|160301|", "|160303|"].iter().map(|pat| {
            let mut v = vec![
                "-p".to_string(), "tcp".to_string(),
                "!".into(), "--dport".into(), "53".into(),
                "-m".into(), "string".into(), "--algo".into(), "bm".into(),
                "--hex-string".into(), pat.to_string(),
            ];
            v.extend(queue_tail(QUEUE_SNI));
            v
        }).collect()
    } else {
        Vec::new()
    }
}

/// r202 全端口 UDP/QUIC 嗅探: 只在 connbytes 可用时装
/// (全端口只判前 16 包, 排除 DNS/NTP); 无 connbytes 时
/// 短头包 plain 不钉会每包进队列, 维持端口表不硬撑。
pub fn allport_udp_rules(connbytes: bool, multiport: bool) -> Vec<Vec<String>> {
    if !connbytes {
        return Vec::new();
    }
    let mut v = vec!["-p".to_string(), "udp".to_string()];
    if multiport {
        v.extend(["-m".into(), "multiport".into(), "!".into(),
                  "--dports".into(), "53,5353,5355,123".into()]);
    } else {
        v.extend(["!".into(), "--dport".into(), "53".into()]);
    }
    v.extend(connbytes_extra(QUIC_QUEUE_CONN_PACKETS));
    v.extend(queue_tail(QUEUE_QUIC));
    vec![v]
}

/// r207 消双重入队: allport 规则前 connmark 守卫 (同链头
/// 口径, 含 app mark 例外)。443 包在端口表队列判完
/// ACCEPT 后继续走链, allport 全端口规则又命中同包二次
/// 入队 (每包多一趟用户态=延迟); 判定已写 connmark
/// (ctnetlink/verdict) 时守卫 RETURN/DROP 截住, 不再
/// 二次入队。connmark 没写上时守卫不命中, 退回旧行为
/// (二次入队走 flow 缓存), 不漏判。只在 allport 非空时
/// 插 (见两处调用点); 守卫非 NFQUEUE, 队列 want 计数
/// 不变, REJ 的 DROP 守卫带 -m connmark 不进拦截计数。
pub fn connmark_decision_guards(app_nonempty: bool) -> Vec<Vec<String>> {
    if app_nonempty {
        vec![
            vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
                "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_BLOCK_MARK),
                "-j".into(), "RETURN".into(),
            ],
            vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
                "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
                "-j".into(), "DROP".into(),
            ],
        ]
    } else {
        vec![
            vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
                "-j".into(), "RETURN".into(),
            ],
            vec![
                "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
                "-j".into(), "DROP".into(),
            ],
        ]
    }
}

pub fn is_quic_port(p: u16) -> bool {
    QUIC_PORTS.contains(&p) || is_dot_port(p)
}

pub fn setup_commands_app(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
) -> Cmds {
    setup_commands_app_mp(cfg, exempt_uids, box_present, v6, app, false)
}

pub fn setup_commands_app_mp(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
    multiport: bool,
) -> Cmds {
    setup_commands_app_mp_captive(cfg, exempt_uids, box_present, v6, app, multiport, false, &[], true)
}

#[allow(clippy::too_many_arguments)]
pub fn setup_commands_app_mp_captive(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
    multiport: bool,
    connbytes: bool,
    captive_ips: &[std::net::IpAddr],
    neg_dst: bool,
) -> Cmds {
    setup_commands_app_mp_captive_x(cfg, exempt_uids, box_present, v6, app, multiport, connbytes, captive_ips, neg_dst, false)
}

#[allow(clippy::too_many_arguments)]
pub fn setup_commands_app_mp_captive_x(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
    multiport: bool,
    connbytes: bool,
    captive_ips: &[std::net::IpAddr],
    // caps.neg_dst: 内核不支持 `! -d` 否定时传 false, 5353/5355
    // 生成无否定版照常入队 (handler 对组播 dst 本就放行, mDNS
    // 进队列只多一次判定), 不再整条丢弃漏判单播 LLMNR/mDNS。
    neg_dst: bool,
    // r202 caps.string_mangle: 无 connbytes 时全端口 TCP
    // 靠 xt_string 预筛 hello (见 allport_tcp_rules)。
    string_match: bool,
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
        for r in port_rules("tcp", &[53, 5353, 5355], multiport, &[], &queue_tail(QUEUE_DNS)) { // r191: 出站 TCP 补 5355 (入站 r190 已判, 出站漏查)
            a.add_owned(r);
        }
        let mc = if v6 { "ff00::/8" } else { "224.0.0.0/4" };
        for port in ["5353", "5355"] {
            if neg_dst {
                a.add(&["-p", "udp", "!", "-d", mc, "--dport", port, "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
            } else {
                a.add(&["-p", "udp", "--dport", port, "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
            }
        }
    };
    a.add(&["-o", "lo", "-j", "RETURN"]);
    if v6 {
        a.add(&["-d", "::1/128", "-j", "RETURN"]);
    } else {
        a.add(&["-d", "127.0.0.0/8", "-j", "RETURN"]);
    }
    a.add(&["-p", "udp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
    a.add(&["-p", "tcp", "--sport", "1053", "--dport", "53", "-m", "owner", "--uid-owner", "0", "-j", "RETURN"]);
    // r216 grace 存量 guard (恒装): 清 Box proxy mark 后 ACCEPT
    // 终止 mangle 遍历, BOX_LOCAL 不再打标改道。Box 插入后
    // 跳转搬移完成前包先过 BOX_LOCAL 已打标, 这里清掉同样直连。
    for m in &cfg.proxy_marks {
        if *m == 0 { continue; }
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_GRACE),
            "-j".into(), "MARK".into(), "--set-xmark".into(), format!("0/{m}"),
        ]);
    }
    a.add_owned(vec![
        "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_GRACE),
        "-j".into(), "ACCEPT".into(),
    ]);
    // r168 captive 探测 IP 绕 Box (见 CAPTIVE_BYPASS_MARK)。必须在
    // proxy mark 段之前打标; r171 起 captive mark 不再被下面
    // proxy-mark RETURN 早放行, 包继续走 DNS/SNI 判定, 出链时
    // BOX_LOCAL 见 bypass mark 放行直连。
    if box_present && cfg.wifi_captive_fix {
        for ip in captive_ips.iter().filter(|ip| ip.is_ipv6() == v6) {
            let extra = vec!["-d".to_string(), ip.to_string()];
            let tail = vec![
                "-j".into(), "MARK".into(), "--set-xmark".into(),
                format!("{CAPTIVE_BYPASS_MARK}/{CAPTIVE_BYPASS_MASK}"),
            ];
            for proto in ["tcp", "udp"] {
                for r in port_rules(proto, &[80, 443], multiport, &extra, &tail) {
                    a.add_owned(r);
                }
            }
        }
    }
    // r154 三认门控：proxy mark 豁免只在 Box 核心在跑时装（SELF
    // 恒装）。Box 不在时同 mark 的其它代理不白嫖；核心出现后
    // daemon slow_tick 立即重挂（absent 有连续样本迟滞防抖）。
    let proxy_marks: &[u32] = if box_present { &cfg.proxy_marks } else { &[] };
    for m in std::iter::once(SELF_MARK).chain(proxy_marks.iter().copied()) {
        if m == 0 {
            continue;
        }
        // r171: captive bypass mark 不早 RETURN (见
        // CAPTIVE_BYPASS_MARK)。诊断 1600 该 RETURN 命中数与
        // captive MARK 命中数逐包相等 (v4 43/v6 3512), 无真
        // Box bypass 流量靠它放行; 跳过后打标包进 SNI 队列,
        // 探测域名放行、共 IP 其它 SNI 照常拦。fix 关时保留
        // 旧 RETURN, 真 bypass 流量口径不变。
        if box_present && cfg.wifi_captive_fix && m == CAPTIVE_BYPASS_MARK {
            continue;
        }
        let s = m.to_string();
        if cfg.dns_filter {
            // r172: proxy mark 豁免只认 uid0 (Box 核心/守护自身出口)。
            // Box 在 mangle 给 app 包打的 TPROXY mark 不是核心出口,
            // 旧版不分 uid 一律 RETURN, app 的 QUIC (filter 链, 在
            // mangle 打标之后) 整段跳过判定——诊断 QUIC 拦截率
            // 1.2%, adblock.turtlecute.org 测试 94/130 漏拦主因。
            // app 包继续走 DNS/SNI/QUIC 判定, 放行后 mark 不变,
            // Box 照常接管; 核心 uid0 出口口径不变, 网速不受影响。
            let extra = vec![
                "-m".into(), "mark".into(), "--mark".into(), mark_mask(m),
                "-m".into(), "owner".into(), "--uid-owner".into(), "0".into(),
            ];
            let tail = vec![
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(CONN_MARK_PROXY_DNS),
            ];
            for r in port_rules("udp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
            // r191: TCP DNS 同样打 connmark。r190 入站加 TCP
            // 响应判定却没给出站 TCP 打标, builder/Box 核心
            // TCP53 应答被自家 CNAME 链丢弃 (诊断 2148:
            // refresh queried 990/fail 413, IP 清单塌一半)。
            for r in port_rules("tcp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
            let _ = &s;
        }
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(m),
            "-m".into(), "owner".into(), "--uid-owner".into(), "0".into(),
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
        for (mark, cm) in [
            (APP_ALLOW_MARK, CONN_MARK_APP_ALLOW_DNS),
            (APP_BLOCK_MARK, CONN_MARK_APP_BLOCK_DNS),
        ] {
            let extra = vec![
                "-m".into(), "mark".into(), "--mark".into(),
                format!("{mark}/{APP_MARK_MASK}"),
            ];
            let tail = vec![
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(cm),
            ];
            for r in port_rules("udp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
            // r191: 按应用放行/拦截的 TCP DNS 应答同口径
            // (放行应答 RETURN 不误杀, 拦截应答 DROP)。
            for r in port_rules("tcp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
        }
    }
    // r170 Box 核心 DNS 豁免 / r171 收窄: r170 给全部 exempt
    // uid (含 uid0) 在 DNS 队列前 CONNMARK+RETURN, 但 uid0 不
    // 只是 mihomo 核心——netd 系统解析器代发的应用 DNS 同样
    // uid0, capture_root 被整段架空。诊断 1600 实证: DNS
    // NFQUEUE 计数 0、uid0 DNS CONNMARK 66 包、proxy mark
    // 规则 0 包, DNS 判定量只剩历史累计。现只豁免非 root
    // exempt uid (Box app); uid0 DNS 回到 capture_root 队列
    // 判定 (handler 内 builder/canary 查询仍豁免不记账, 节点/
    // 订阅域名不在广告名单), 响应也回队列3 做 CNAME 判定,
    // 即 r170 前口径。capture_root=0 时 uid0 仍被下方 exempt
    // RETURN 放行, 开关语义不变。
    if cfg.dns_filter && box_present {
        for uid in exempt_uids {
            if *uid == 0 {
                continue;
            }
            let extra = vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
            ];
            let tail = vec![
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(CONN_MARK_PROXY_DNS),
            ];
            for r in port_rules("udp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
            // r191: Box app TCP DNS 应答同豁免 (见上)。
            for r in port_rules("tcp", &[53, 5353, 5355], multiport, &extra, &tail) {
                a.add_owned(r);
            }
            a.add_owned(vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                "-j".into(), "RETURN".into(),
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
        let extra = vec![
            "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
        ];
        for r in port_rules("udp", QUIC_PORTS, multiport, &extra, &["-j".into(), "RETURN".into()]) {
            a.add_owned(r);
        }
    }
    if cfg.dns_filter && !cfg.dns_capture_root {
        add_dns(&mut a);
    }
    // SNI 端口 + DoT 853 同队列: multiport 时合并一条 (14+1=15 上限内)
    let mut sni_ports: Vec<u16> = Vec::new();
    if cfg.sni_filter || cfg.doh_filter {
        sni_ports.extend_from_slice(SNI_PORTS);
    }
    if cfg.dot_filter {
        sni_ports.push(DOT_PORT);
    }
    let sni_extra: Vec<String> = if connbytes {
        connbytes_extra(SNI_QUEUE_CONN_PACKETS)
    } else {
        Vec::new()
    };
    for r in port_rules("tcp", &sni_ports, multiport, &sni_extra, &queue_tail(QUEUE_SNI)) {
        a.add_owned(r);
    }
    // r202 全端口 TCP 嗅探 (表外端口补漏, 门控见 helper)
    // r207: allport 前加 connmark 守卫, 端口表判完的
    // 443 包不再二次入队 (见 connmark_decision_guards)。
    if !sni_ports.is_empty() {
        let allport = allport_tcp_rules(connbytes, string_match, multiport);
        if !allport.is_empty() {
            for r in connmark_decision_guards(!app.is_empty()) {
                a.add_owned(r);
            }
            for r in allport {
                a.add_owned(r);
            }
        }
    }
    // r167: SNI 放行存 connmark (见 DECISION_ALLOW_MARK)。必须在
    // SNI 队列规则之后: verdict 置位后包继续走到这里。CONNMARK/
    // MARK target 不支持时 caps 过滤逐条丢弃, 不影响判定本身。
    if !sni_ports.is_empty() {
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(DECISION_ALLOW_MARK),
            "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
            connmark_full(if cfg.boot_grace { CONN_MARK_GRACE } else { CONN_MARK_ALLOW }),
        ]);
        a.add_owned(vec![
            "-m".into(), "mark".into(), "--mark".into(), mark_mask(DECISION_ALLOW_MARK),
            "-j".into(), "MARK".into(), "--set-xmark".into(),
            format!("0/{DECISION_ALLOW_MARK}"),
        ]);
    }
    // r218 诊断1733: grace 期未判定完/守护起来前已建立的长
    // 连接拿不到 grace connmark (plain verdict 不打标, 或
    // connbytes 窗口已过根本不进队列), Box 插入后被改道
    // 毒化, 抖音首开搜索仍无网络。判定窗口已耗尽的流
    // (TCP>24 包/UDP>16 包, 后续包本就不再进队列判定)
    // 在链尾补打 grace: 不提前打标、不跳过判定, 拦截口径
    // 不变; BLOCK 流在上方守卫已被 DROP 截住走不到这里。
    // grace 关时 swap_grace_tail_to_allow 原地换 ALLOW 版。
    if cfg.boot_grace && connbytes {
        for (proto, packets, excl) in [
            ("tcp", SNI_QUEUE_CONN_PACKETS + 1, "53,5353,5355"),
            ("udp", QUIC_QUEUE_CONN_PACKETS + 1, "53,5353,5355,123"),
        ] {
            let mut v = vec!["-p".to_string(), proto.to_string()];
            if multiport {
                v.extend(["-m".into(), "multiport".into(), "!".into(),
                          "--dports".into(), excl.into()]);
            } else {
                v.extend(["!".into(), "--dport".into(), "53".into()]);
            }
            v.extend([
                "-m".into(), "connbytes".into(), "--connbytes".into(),
                format!("{packets}:"), "--connbytes-dir".into(),
                "original".into(), "--connbytes-mode".into(), "packets".into(),
                "-j".into(), "CONNMARK".into(), "--set-xmark".into(),
                connmark_full(CONN_MARK_GRACE),
            ]);
            a.add_owned(v);
        }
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

pub fn inbound_commands(cfg: &Config, box_present: bool, v6: bool, neg_dst: bool) -> Cmds {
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
    let proxy_marks: &[u32] = if box_present { &cfg.proxy_marks } else { &[] };
    for m in std::iter::once(SELF_MARK).chain(proxy_marks.iter().copied()) {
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
    // neg_dst=false 无否定版入队 (同出站口径; 入站 handler 对
    // 组播 src/dst 本就放行, 不误杀 mDNS 应答)。
    for port in ["5353", "5355"] {
        if neg_dst {
            a.add(&["-p", "udp", "!", "-d", mc, "--sport", port, "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        } else {
            a.add(&["-p", "udp", "--sport", port, "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
        }
    }
    // r190: TCP DNS 响应也判 CNAME/SVCB/ECH 链。大应答 TC
    // 截断后走 TCP 重查是常态, 链目标恰在这种应答里,
    // 旧版入站只挂 UDP 全漏。
    a.add(&["-p", "tcp", "--sport", "53", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    a.add(&["-p", "tcp", "--sport", "5353", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
    a.add(&["-p", "tcp", "--sport", "5355", "-j", "NFQUEUE", "--queue-num", &q, "--queue-bypass"]);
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
    reject_commands_app_mp(cfg, exempt_uids, box_present, v6, app, false, false)
}

pub fn reject_commands_app_mp(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
    multiport: bool,
    connbytes: bool,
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
    // r216 grace 存量 QUIC guard: ACCEPT 终止 filter 遍历,
    // 跳过 BOX_QUIC_OUTPUT 无条件 REJECT (恒装, 见 CONN_MARK_GRACE)。
    a.add_owned(vec![
        "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_GRACE),
        "-j".into(), "ACCEPT".into(),
    ]);
    for uid in exempt_uids {
        if !box_present && *uid != 0 {
            continue;
        }
        a.add_owned(vec![
            "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
            "-j".into(), "RETURN".into(),
        ]);
    }
    // r165: 已判定连接早返回，移到 app 段之前——旧位置在 app
    // 放行 uid 的 NFQUEUE 规则之后，放行应用 QUIC 每包仍进队列，
    // connmark 旁路对它们无效。带 app mark 守卫（与 mangle 链
    // 一致）：改成拦截的应用不吃旧 allow connmark、改成放行的
    // 不吃旧 block connmark，不依赖 conntrack 工具清缓存。
    if !app.is_empty() {
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
            "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
            "-j".into(), "DROP".into(),
        ]);
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
            "-m".into(), "mark".into(), "!".into(), "--mark".into(), mark_mask(APP_BLOCK_MARK),
            "-j".into(), "RETURN".into(),
        ]);
    } else {
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_BLOCK),
            "-j".into(), "DROP".into(),
        ]);
        a.add_owned(vec![
            "-m".into(), "connmark".into(), "--mark".into(), connmark_full(CONN_MARK_ALLOW),
            "-j".into(), "RETURN".into(),
        ]);
    }
    if !app.is_empty() {
        if cfg.quic_mode == 2 {
            let ports: Vec<u16> = quic_judge_ports(cfg);
            for e in app {
                if e.mode != AppRuleMode::Allow {
                    continue;
                }
                let mut extra = vec![
                    "-m".into(), "owner".into(), "--uid-owner".into(), e.uid.to_string(),
                ];
                if connbytes {
                    extra.extend(connbytes_extra(QUIC_QUEUE_CONN_PACKETS));
                }
                for r in port_rules("udp", &ports, multiport, &extra, &queue_tail(QUEUE_QUIC)) {
                    a.add_owned(r);
                }
            }
            let mut extra = vec![
                "-m".into(), "mark".into(), "--mark".into(), mark_mask(APP_ALLOW_MARK),
            ];
            if connbytes {
                extra.extend(connbytes_extra(QUIC_QUEUE_CONN_PACKETS));
            }
            for r in port_rules("udp", &ports, multiport, &extra, &queue_tail(QUEUE_QUIC)) {
                a.add_owned(r);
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
    // r165: connmark 早返回已移到 app 段之前（见上），这里只留
    // Box mark 提前，免进队列再豁免。
    // r171: captive bypass mark 不在此早 RETURN (与 mangle 链
    // 同口径): 探测 IP 共 IP 的 UDP443 进 QUIC 队列判定,
    // 探测域名放行; 诊断 1600 此 RETURN v4 命中 19 包。
    if box_present {
        for m in &cfg.proxy_marks {
            if *m == 0 || (cfg.wifi_captive_fix && *m == CAPTIVE_BYPASS_MARK) {
                continue;
            }
            // r172: 同 mangle 口径, 只豁免 uid0 核心出口; app 包
            // 带 Box TPROXY mark 进 REJ 链必须继续走 QUIC 队列。
            a.add_owned(vec![
                "-m".into(), "mark".into(), "--mark".into(), mark_mask(*m),
                "-m".into(), "owner".into(), "--uid-owner".into(), "0".into(),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    if cfg.doh_filter {
        // r166: 每网段 tcp10+udp4 条 -> multiport 各 1 条 (616->88)
        for cidr in load_doh_nets(v6) {
            let extra = vec!["-d".into(), cidr];
            let tail = vec!["-j".into(), "REJECT".into()];
            for r in port_rules("tcp", DOH_CIDR_TCP_PORTS, multiport, &extra, &tail) {
                a.add_owned(r);
            }
            for r in port_rules("udp", DOH_CIDR_UDP_PORTS, multiport, &extra, &tail) {
                a.add_owned(r);
            }
        }
    }
    if cfg.quic_mode == 1 || cfg.quic_mode == 2 {
        // 豁免 RETURN 与队列/拒绝同集 (r200: mode1 也含
        // 853/784, dot||doh, 见 quic_reject_ports)
        let ports: Vec<u16> = quic_judge_ports(cfg);
        for uid in resolve_package_uids(&cfg.quic_exempt_pkgs) {
            let extra = vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
            ];
            for r in port_rules("udp", &ports, multiport, &extra, &["-j".into(), "RETURN".into()]) {
                a.add_owned(r);
            }
        }
    }
    if cfg.quic_mode == 2 {
        let ports: Vec<u16> = quic_judge_ports(cfg);
        let quic_extra: Vec<String> = if connbytes {
            connbytes_extra(QUIC_QUEUE_CONN_PACKETS)
        } else {
            Vec::new()
        };
        for r in port_rules("udp", &ports, multiport, &quic_extra, &queue_tail(QUEUE_QUIC)) {
            a.add_owned(r);
        }
        // r202 全端口 UDP/QUIC 嗅探 (connbytes 门控)
        // r207: allport 前加 connmark 守卫, QUIC 端口表
        // 判完的 443 包不再二次入队。
        let allport = allport_udp_rules(connbytes, multiport);
        if !allport.is_empty() {
            for r in connmark_decision_guards(!app.is_empty()) {
                a.add_owned(r);
            }
            for r in allport {
                a.add_owned(r);
            }
        }
    }
    if cfg.quic_mode == 1 {
        // r200: 拒绝集含 DoQ 853/784 (dot||doh)
        let ports = quic_reject_ports(cfg);
        for r in port_rules("udp", &ports, multiport, &[], &["-j".into(), "REJECT".into()]) {
            a.add_owned(r);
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
    critical_rule_checks_app_mp(cfg, exempt_uids, box_present, v6, app, false, false, false, true)
}

pub fn critical_rule_checks_app_mp(
    cfg: &Config,
    exempt_uids: &[i32],
    box_present: bool,
    v6: bool,
    app: &[AppRuleEntry],
    multiport: bool,
    // r170: 与生成侧同口径——mangle 链传 caps.connbytes_mangle、
    // filter 链传 caps.connbytes_filter; wrapper 传 false 即旧形态。
    connbytes_mangle: bool,
    connbytes_filter: bool,
    // 与生成侧同口径: caps.neg_dst, false 时查无否定版 5353/5355
    neg_dst: bool,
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
    collect(setup_commands_app_mp_captive(cfg, exempt_uids, box_present, v6, app, multiport, connbytes_mangle, &[], neg_dst), &mut out);
    out.push(RuleCheck {
        table: "mangle".into(),
        chain: "OUTPUT".into(),
        args: vec!["-j".into(), CHAIN_NAME.into()],
    });
    if cfg.dns_filter {
        collect(inbound_commands(cfg, box_present, v6, neg_dst), &mut out);
        out.push(RuleCheck {
            table: "mangle".into(),
            chain: "INPUT".into(),
            args: vec!["-j".into(), CHAIN_NAME_IN.into()],
        });
    }
    if need_reject_app(cfg, app) {
        collect(reject_commands_app_mp(cfg, exempt_uids, box_present, v6, app, multiport, connbytes_filter), &mut out);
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
    let path = crate::paths::data_dir().join("lists/doh_nets.txt");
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
            path: dir.join("log/doh_watch.log"),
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
