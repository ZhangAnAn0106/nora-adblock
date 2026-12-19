//! Unit tests (cfg(test) only): ported expectations from the Go daemon.
use crate::config::{load_config, Config};
use crate::daemon::FlowTable;
use crate::detach::detach_should_close;
use crate::fetch::{base64_decode, base64_encode, parse_https_url};
use crate::daemon::mark_exempt_uid_ok;
use crate::handlers::{build_tcp_reset, decided_no_name, is_ip_or_single_label};
use crate::parsecmd::mirror_rule_line_full;
use crate::rules::{
    inbound_commands, need_reject_app, reject_commands_app, reject_commands_app_mp,
    chain_has_dot_rule, is_captive_domain, merge_captive_ips, setup_commands_app, setup_commands_app_mp,
    setup_commands_app_mp_captive,
    APP_ALLOW_MARK, APP_BLOCK_MARK, CAPTIVE_BYPASS_MARK, CAPTIVE_BYPASS_MASK, CONN_MARK_ALLOW, CONN_MARK_PROXY_DNS,
    CONN_MARK_BLOCK, CONN_MARK_GRACE, DECISION_ALLOW_MARK, SELF_MARK,
};
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nora-daemon-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    crate::paths::ensure_layout(&d);
    d
}

#[test]
fn parse_rules_lines() {
    let t = |s: &str| mirror_rule_line_full(s);
    assert_eq!(t("||ads.example.com^"), Some(("ads.example.com".into(), false, false)));
    assert_eq!(t("||a.example.com^$important"), Some(("a.example.com".into(), false, true)));
    assert_eq!(t("@@||a.example.com^$important,third-party"), Some(("a.example.com".into(), false, true)));
    assert_eq!(t("||a.example.com^$badfilter"), None);
    assert_eq!(t("||a.example.com^$~important"), Some(("a.example.com".into(), false, false)));
    assert_eq!(t("0.0.0.0 hosts.example.com"), Some(("hosts.example.com".into(), false, false)));
    assert_eq!(t("127.0.0.1 h.example.com # note"), Some(("h.example.com".into(), false, false)));
    assert_eq!(t(":: v6.example.com"), Some(("v6.example.com".into(), false, false)));
    assert_eq!(t("*.wild.example.com"), Some(("wild.example.com".into(), false, false)));
    assert_eq!(t("sub.*.example.com"), Some(("sub.*.example.com".into(), true, false)));
    assert_eq!(t("UPPER.Example.COM."), Some(("upper.example.com".into(), false, false)));
    assert_eq!(t("! comment"), None);
    assert_eq!(t("# comment"), None);
    assert_eq!(t(""), None);
    assert_eq!(t("multi field line"), None);
    assert_eq!(t("||example.com/path^"), None);
    // 补漏: 例外行 domain= 作用域放行整行丢弃, 不全局放行;
    // 无 domain= 的例外/带 domain= 的 block 行口径不变。
    assert_eq!(t("@@||a.example.com^$domain=site.example.com"), None);
    assert_eq!(t("@@||a.example.com^$important,domain=site.example.com|other.example.com"), None);
    assert_eq!(t("@@||a.example.com^$DOMAIN=site.example.com"), None);
    assert_eq!(t("@@||a.example.com^$third-party"), Some(("a.example.com".into(), false, false)));
    assert_eq!(t("||a.example.com^$domain=site.example.com"), Some(("a.example.com".into(), false, false)));
}

#[test]
fn mark_exempt_uid_gate() {
    // mark 豁免只认 uid0 / uid 缺失, 已知 app uid 不豁免。
    assert!(mark_exempt_uid_ok(None));
    assert!(mark_exempt_uid_ok(Some(0)));
    assert!(!mark_exempt_uid_ok(Some(10123)));
}

#[test]
fn ip_or_single_label_names() {
    assert!(is_ip_or_single_label("1.2.3.4"));
    assert!(is_ip_or_single_label("[2001:db8::1]"));
    assert!(is_ip_or_single_label("localhost"));
    assert!(is_ip_or_single_label("intranet."));
    assert!(is_ip_or_single_label("com"));
    assert!(!is_ip_or_single_label("ads.example.com"));
    assert!(!is_ip_or_single_label(""));
}

#[test]
fn decided_no_name_shapes() {
    // 完整 hello 无 SNI / 明文 HTTP: 已判完可钉。
    assert!(decided_no_name(&[0x16, 0x03, 0x01, 0x00, 0x00]));
    assert!(decided_no_name(b"GET / HTTP/1.1\r\n\r\n"));
    // 加密记录 / 未知载荷: 无名未判完不钉。
    assert!(!decided_no_name(&[0x17, 0x03, 0x03, 0x00, 0x10]));
    assert!(!decided_no_name(b"\x00\x01\x02\x03"));
    assert!(!decided_no_name(b""));
}

#[test]
fn detach_fd_decision() {
    // O_CLOEXEC set -> keep; clear -> close; unreadable flags -> only pipe/socket
    assert!(!detach_should_close(0o2000000, true, "pipe:[1]"));
    assert!(detach_should_close(0, true, "/dev/null"));
    assert!(detach_should_close(0, false, "pipe:[123]"));
    assert!(detach_should_close(0, false, "socket:[123]"));
    assert!(!detach_should_close(0, false, "/data/file"));
}

#[test]
fn config_defaults_and_parse() {
    let d = tmpdir("cfg");
    let cfg = load_config(&d.join("config"));
    assert!(cfg.enabled && cfg.dns_filter && cfg.sni_filter && cfg.logging);
    assert!(!cfg.dot_filter && !cfg.doh_filter && !cfg.conn_log);
    assert_eq!(cfg.quic_mode, 1);
    assert_eq!(cfg.ipblk_mode, 1);
    assert_eq!(cfg.proxy_uids, vec![0]);
    assert_eq!(cfg.proxy_marks.len(), 3);
    std::fs::write(
        d.join("config"),
        "ENABLED=1\nDOT_FILTER=1\nDOH_FILTER=1\nIPBLK_MODE=2\nQUIC_MODE=1\nLOGGING=yes\nUNKNOWN_KEY=5\nbadline\nCLOUD_INTERVAL_HOURS=12\n",
    )
    .unwrap();
    let cfg = load_config(&d.join("config"));
    assert!(cfg.dot_filter && cfg.doh_filter);
    assert_eq!(cfg.ipblk_mode, 2);
    assert_eq!(cfg.quic_mode, 2, "IPBLK_MODE forces QUIC_MODE");
    assert!(cfg.logging, "non 1/0 bool keeps default");
    assert_eq!(cfg.cloud_interval_hours, 12);
    std::fs::write(d.join("config"), "QUIC_FILTER=0\n").unwrap();
    let cfg = load_config(&d.join("config"));
    assert_eq!(cfg.quic_mode, 0);
}

#[test]
fn chain_marks_and_queues() {
    assert_eq!(CONN_MARK_ALLOW, 0x4E520001);
    assert_eq!(CONN_MARK_BLOCK, 0x4E520002);
    assert_eq!(SELF_MARK, 0x4E500000);
    assert_eq!(SELF_MARK & 0x000F_FFFF, 0, "SELF_MARK must not pollute netd fwmark fields");
    assert_eq!(APP_ALLOW_MARK, 0x00800000);
    assert_eq!(APP_BLOCK_MARK, 0x00200000);
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    cfg.doh_filter = true;
    cfg.ipblk_mode = 2;
    cfg.quic_mode = 2;
    let cmds = setup_commands_app(&cfg, &[0, 10381], true, false, &[]);
    let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
    let all = flat.join("\n");
    assert!(all.contains("-N NORA_ADBLOCK"), "{all}");
    assert!(all.contains("--queue-num 0"), "dns queue: {all}");
    assert!(all.contains("--queue-num 1"), "sni queue: {all}");
    assert!(all.contains("--queue-bypass"), "{all}");
    assert!(all.contains(&format!("--mark {SELF_MARK}/{SELF_MARK}")), "{all}");
    // r167: SNI 放行存 connmark 必须在 SNI 队列之后, 且清位在后
    let sni_q = all.rfind("--queue-num 1").unwrap();
    let save = all
        .find(&format!(
            "-m mark --mark {DECISION_ALLOW_MARK}/{DECISION_ALLOW_MARK} -j CONNMARK --set-xmark {CONN_MARK_ALLOW}/4294967295"
        ))
        .unwrap();
    let clear = all
        .find(&format!("-j MARK --set-xmark 0/{DECISION_ALLOW_MARK}"))
        .unwrap();
    assert!(sni_q < save && save < clear, "decision save order: {all}");
    assert_eq!(DECISION_ALLOW_MARK & 0x000f_ffff, 0, "netd low bits clear");
    assert_eq!(DECISION_ALLOW_MARK & (APP_ALLOW_MARK | APP_BLOCK_MARK), 0);
    // r216 grace guard 恒装 + grace 期尾存 grace connmark
    assert!(all.contains(&format!("connmark --mark {CONN_MARK_GRACE}/4294967295 -j ACCEPT")), "{all}");
    cfg.boot_grace = true;
    let g = setup_commands_app(&cfg, &[0, 10381], true, false, &[])
        .iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(g.contains(&format!("-j CONNMARK --set-xmark {CONN_MARK_GRACE}/4294967295")), "{g}");
    cfg.boot_grace = false;
    let inb = inbound_commands(&cfg, true, false, true);
    let inb_all = inb.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(inb_all.contains("NORA_ADBLOCK_IN"), "{inb_all}");
    assert!(inb_all.contains("--queue-num 3"), "{inb_all}");
    assert!(need_reject_app(&cfg, &[]));
    let rej = reject_commands_app(&cfg, &[0], true, false, &[]);
    let rej_all = rej.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(rej_all.contains("NORA_ADBLOCK_REJ"), "{rej_all}");
    assert!(rej_all.contains("--queue-num 2"), "quic mode2 queue: {rej_all}");
    // r164: connmark 早返回必须在 DoH 网段 REJECT 与 QUIC 队列之前
    let cm = rej_all.find(&format!("connmark --mark {CONN_MARK_ALLOW}/4294967295")).unwrap();
    let quic_q = rej_all.find("--queue-num 2").unwrap();
    assert!(cm < quic_q, "connmark bypass order: {rej_all}");
    assert!(rej_all.contains(&format!("connmark --mark {CONN_MARK_GRACE}/4294967295 -j ACCEPT")), "{rej_all}");
    if let Some(doh_rej) = rej_all.find("-j REJECT") {
        assert!(cm < doh_rej, "connmark before doh cidr: {rej_all}");
    }
    // mode1: plain REJECT, no --reject-with
    cfg.ipblk_mode = 1;
    cfg.quic_mode = 1;
    let rej = reject_commands_app(&cfg, &[0], true, false, &[]);
    let rej_all = rej.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(rej_all.contains("-j REJECT"), "{rej_all}");
    assert!(!rej_all.contains("--reject-with"), "{rej_all}");
}

#[test]
fn grace_tail_swap_positions() {
    // r217 诊断1725: grace off 后链尾仍打 grace。定位只认
    // 尾规则 (-m mark 判定 bit + CONNMARK set grace),
    // guard (-m connmark grace ACCEPT) 与 ALLOW 尾不误认,
    // 规则号只数本链 -A 行。
    use crate::ipt::{grace_tail_replace_cmd, grace_tail_rule_positions};
    let listing = "\
-P NORA_ADBLOCK ACCEPT
-A NORA_ADBLOCK -o lo -j RETURN
-A NORA_ADBLOCK -m connmark --mark 0x4e520006/0xffffffff -j MARK --set-xmark 0/0x1000000
-A NORA_ADBLOCK -m connmark --mark 0x4e520006/0xffffffff -j ACCEPT
-A NORA_ADBLOCK -p tcp -m multiport --dports 443,8443 -j NFQUEUE --queue-num 1 --queue-bypass
-A NORA_ADBLOCK -m mark --mark 0x400000/0x400000 -j CONNMARK --set-xmark 0x4e520006/0xffffffff
-A NORA_ADBLOCK -m mark --mark 0x400000/0x400000 -j MARK --set-xmark 0/0x400000
";
    assert_eq!(grace_tail_rule_positions(listing), vec![5]);
    // 十进制 dump 形态同认
    let dec = format!(
        "-A NORA_ADBLOCK -j RETURN\n-A NORA_ADBLOCK -m mark --mark {DECISION_ALLOW_MARK}/{DECISION_ALLOW_MARK} -j CONNMARK --set-xmark {CONN_MARK_GRACE}/4294967295\n"
    );
    assert_eq!(grace_tail_rule_positions(&dec), vec![2]);
    // 已是 ALLOW 尾 / 无尾: 空 (swap 视为已好)
    let allow = "-A NORA_ADBLOCK -m mark --mark 0x400000/0x400000 -j CONNMARK --set-xmark 0x4e520001/0xffffffff\n";
    assert!(grace_tail_rule_positions(allow).is_empty());
    assert!(grace_tail_rule_positions("-P NORA_ADBLOCK ACCEPT\n").is_empty());
    assert!(grace_tail_rule_positions("").is_empty());
    // -R 命令与 rules.rs 非 grace 尾同形态, 只换 connmark 值
    assert_eq!(
        grace_tail_replace_cmd(5).join(" "),
        format!(
            "-w -t mangle -R NORA_ADBLOCK 5 -m mark --mark {DECISION_ALLOW_MARK}/{DECISION_ALLOW_MARK} -j CONNMARK --set-xmark {CONN_MARK_ALLOW}/4294967295"
        )
    );
}

#[test]
fn grace_connbytes_tail_and_conntrack_stamp() {
    // r218 诊断1733: connbytes 耗尽补打标尾定位+替换形态,
    // guard/ALLOW 不误认。
    use crate::ipt::grace_tail_rules;
    let listing = "-A NORA_ADBLOCK -o lo -j RETURN
-A NORA_ADBLOCK -m connmark --mark 0x4e520006/0xffffffff -j ACCEPT
-A NORA_ADBLOCK -m mark --mark 0x400000/0x400000 -j CONNMARK --set-xmark 0x4e520006/0xffffffff
-A NORA_ADBLOCK -p tcp -m multiport ! --dports 53,5353,5355 -m connbytes --connbytes 25: --connbytes-dir original --connbytes-mode packets -j CONNMARK --set-xmark 0x4e520006/0xffffffff
-A NORA_ADBLOCK -p udp -m multiport ! --dports 53,5353,5355,123 -m connbytes --connbytes 17: --connbytes-dir original --connbytes-mode packets -j CONNMARK --set-xmark 0x4e520006/0xffffffff
";
    let rules = grace_tail_rules(listing);
    assert_eq!(rules.iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![3, 4, 5]);
    assert!(rules[1].1.join(" ").contains("-p tcp"), "{:?}", rules[1].1);
    assert!(rules[1].1.join(" ").contains("--connbytes 25:"), "{:?}", rules[1].1);
    assert!(rules[1].1.join(" ").contains(&format!("{CONN_MARK_ALLOW}/4294967295")), "{:?}", rules[1].1);
    assert!(rules[2].1.join(" ").contains("--connbytes 17:"), "{:?}", rules[2].1);
    // conntrack 存量流筛选: 公网打标, DNS/私网/假IP/BLOCK 跳过
    let ct = "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.5.10 dst=1.2.3.4 sport=40000 dport=443 src=1.2.3.4 dst=192.168.5.10 sport=443 dport=40000 [ASSURED] mark=0 use=1
ipv4 2 udp 17 29 src=192.168.5.10 dst=8.8.8.8 sport=40001 dport=53 src=8.8.8.8 dst=192.168.5.10 sport=53 dport=40001 mark=0 use=1
ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.10 dst=198.18.0.5 sport=40002 dport=443 src=198.18.0.5 dst=192.168.5.10 sport=443 dport=40002 mark=0 use=1
ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.10 dst=5.6.7.8 sport=40003 dport=443 src=5.6.7.8 dst=192.168.5.10 sport=443 dport=40003 mark=1313996802 use=1
ipv6 10 udp 17 29 src=240e::1 dst=240e::2 sport=40004 dport=443 src=240e::2 dst=240e::1 sport=443 dport=40004 mark=0 use=1
";
    // 1313996802 = 0x4e520002 CONN_MARK_BLOCK
    let cands = crate::nfqueue::parse_conntrack_grace_candidates(ct, CONN_MARK_GRACE);
    assert_eq!(cands.len(), 2, "only public tcp443 + v6 udp443");
}

#[test]
fn flow_table_basics() {
    let f = FlowTable::new();
    f.put_named(b"k1".to_vec(), true, "ads.example.com");
    let e = f.get_entry(b"k1").unwrap();
    assert!(e.blocked && &*e.name == "ads.example.com");
    f.put_ttl(b"k2".to_vec(), false, -10);
    assert!(f.get_entry(b"k2").is_none(), "expired entry dropped");
    // r166 tag 重传识别
    f.put_tagged(b"k3".to_vec(), false, "www.example.com", 42);
    assert_eq!(f.get_entry(b"k3").unwrap().tag, 42);
    f.clear();
    assert!(f.get_entry(b"k1").is_none());
}

#[test]
fn multiport_merges_port_rules() {
    // r166: multiport 时 SNI+DoT 一条、QUIC 一条、DoH 网段每网段两条;
    // 不支持时保持逐端口旧形态 (条数明显更多且无 multiport)。
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    cfg.doh_filter = true;
    cfg.quic_mode = 2;
    let mp = setup_commands_app_mp(&cfg, &[0, 10381], true, false, &[], true);
    let mp_all = mp.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(mp_all.contains("--dports 443,8443,80,2053,2083,2087,2096,8080,8888,9443,8000,8081,9000,3128,4433"), "{mp_all}");
    assert!(mp_all.contains("--dports 53,5353,5355"), "{mp_all}");
    // r191: 出站 TCP DNS 队列含 5355; 豁免 connmark TCP/UDP 双打;
    // captive mark 不装 CONNMARK (生成/校验同口径, 防整链重建)。
    assert!(mp_all.contains("-p tcp -m multiport --dports 53,5353,5355 -j NFQUEUE"), "{mp_all}");
    assert!(mp_all.contains("-p tcp -m multiport --dports 53,5353,5355 -m mark --mark 1313865728/1313865728 -m owner --uid-owner 0 -j CONNMARK"), "{mp_all}");
    assert!(!mp_all.contains("--mark 33554432/33554432 -m owner --uid-owner 0 -j CONNMARK"), "{mp_all}");
    let plain = setup_commands_app(&cfg, &[0, 10381], true, false, &[]);
    assert!(!plain.iter().any(|c| c.join(" ").contains("multiport")));
    assert!(mp.len() < plain.len(), "mp {} vs plain {}", mp.len(), plain.len());
    let rej_mp = reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false);
    let rej_all = rej_mp.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(rej_all.contains("--dports 8001,8082,8088,8090,8444,8880,9001,9090,10080,10443,853,784"), "{rej_all}");
    let rej_plain = reject_commands_app(&cfg, &[0], true, false, &[]);
    assert!(rej_mp.len() <= rej_plain.len());
}

#[test]
fn tcp_reset_build() {
    // IPv4 TCP packet: src 10.0.0.2:12345 -> dst 93.184.216.34:53, seq 100, payload 4
    let mut pkt = vec![0u8; 40 + 4];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
    pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&100u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&777u32.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = 0x18; // PSH|ACK
    let pi = nora_packet::parse_packet(&pkt).unwrap();
    let rst = build_tcp_reset(&pkt, &pi).unwrap();
    assert_eq!(rst.len(), 40);
    assert_eq!(&rst[12..16], &[93, 184, 216, 34]);
    assert_eq!(&rst[16..20], &[10, 0, 0, 2]);
    assert_eq!(u16::from_be_bytes([rst[20], rst[21]]), 53);
    assert_eq!(u16::from_be_bytes([rst[22], rst[23]]), 12345);
    assert_eq!(u32::from_be_bytes([rst[24], rst[25], rst[26], rst[27]]), 777);
    assert_eq!(u32::from_be_bytes([rst[28], rst[29], rst[30], rst[31]]), 104);
    assert_eq!(rst[33], 0x14);
}

#[test]
fn fetch_url_and_base64() {
    let u = parse_https_url("https://example.com/path?q=1#frag").unwrap();
    assert_eq!(u.host, "example.com");
    assert_eq!(u.port, 443);
    assert_eq!(u.path, "/path?q=1");
    let u = parse_https_url("https://user:pass@host.example:8443").unwrap();
    assert_eq!(u.host, "host.example");
    assert_eq!(u.port, 8443);
    assert_eq!(u.userinfo.as_deref(), Some("user:pass"));
    assert!(parse_https_url("http://example.com/").is_none());
    assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
}

#[test]
fn applabel_clean() {
    assert_eq!(crate::applabel::clean_label("  My App \n"), "My App");
    assert_eq!(crate::applabel::clean_label("@2131165184"), "");
    assert_eq!(crate::applabel::clean_label("a\tb|c"), "a b c");
}

#[test]
fn stats_format() {
    crate::tz::init_timezone();
    let d = tmpdir("stats");
    let blog = crate::stats::BlockLog::new(&d);
    blog.record_judged_blocked(crate::stats::Layer::Dns, true, 120, "ads.example.com", 10123);
    blog.record_judged_layer(crate::stats::Layer::Sni, false, 80);
    blog.record_judged_layer(crate::stats::Layer::Ech, true, 0);
    blog.flush(1000, 50);
    let text = std::fs::read_to_string(d.join("run/blocked_stats")).unwrap();
    assert!(text.contains("total=1\n"), "{text}");
    assert!(text.contains("judged=2\n"), "ech sub-layer not in judged: {text}");
    assert!(text.contains("rules=1000\n"), "{text}");
    assert!(text.contains("whitelist=50\n"), "{text}");
    assert!(text.contains("layer_dns_judged=1\n"), "{text}");
    assert!(text.contains("layer_dns_blocked=1\n"), "{text}");
    assert!(text.contains("layer_ech_blocked=1\n"), "{text}");
    assert!(text.lines().any(|l| l.starts_with("ads.example.com 1 ")), "{text}");
    let hour = std::fs::read_to_string(d.join("run/hour_stats.tsv")).unwrap();
    assert!(hour.contains("\t2\t1"), "{hour}");
}

#[test]
fn egress_ip_rule_parse_vivo_style() {
    // vivo/Android policy routing shape: main has no default, root
    // ruled to main unless explicit netId mark; default network is
    // wlan0 table via uidrange rule.
    let text = "\
0:\tfrom all lookup local\n\
10000:\tfrom all fwmark 0xc0000/0xd0000 lookup legacy_system\n\
11000:\tfrom all iif lo oif wlan0 uidrange 0-99999 lookup wlan0\n\
13000:\tfrom all fwmark 0x10064/0x1ffff uidrange 0-99999 lookup wlan0\n\
13000:\tfrom all fwmark 0x10065/0x1ffff uidrange 0-99999 lookup ccmni0\n\
16000:\tfrom all fwmark 0x0/0x20000 uidrange 0-99999 lookup wlan0\n\
23000:\tfrom all fwmark 0x0/0xffff uidrange 0-0 lookup main\n\
32000:\tfrom all unreachable\n";
    let (nets, defaults) = crate::fetch::parse_ip_rules(text);
    assert_eq!(defaults, vec!["wlan0".to_string()]);
    assert_eq!(nets.len(), 2);
    assert_eq!(nets[0].net_id, 100);
    assert_eq!(nets[0].table, "wlan0");
    assert_eq!(nets[1].net_id, 101);
    // explicit mark: netId | explicit | protected | permission3
    assert_eq!(crate::fetch::netd_explicit_mark(100, 3), 0xf0064);
    assert_eq!(crate::fetch::netd_explicit_mark(100, 0), 0x30064);
    // socket mark keeps SELF magic, netd fields intact
    let mark = SELF_MARK | crate::fetch::netd_explicit_mark(100, 3);
    assert_eq!(mark & SELF_MARK, SELF_MARK);
    assert_eq!(mark & 0xffff, 100);
    assert_eq!(mark & 0xf0000, 0xf0000);
}

#[test]
fn nfqueue_open_config_is_one_combined_message() {
    // Regression (vivo soft reboot ENODEV): BIND+PARAMS+MAXLEN+
    // FLAGS/MASK must ride in ONE NFQNL_MSG_CONFIG like go-nfqueue,
    // not separate ACKed messages where PARAMS can find no instance.
    let msg = crate::nfqueue::build_open_config(0, 7, 4096);
    let len = u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize;
    assert_eq!(len, msg.len());
    let typ = u16::from_ne_bytes([msg[4], msg[5]]);
    assert_eq!(typ, (3 << 8) | 2); // NFNL_SUBSYS_QUEUE | NFQNL_MSG_CONFIG
    let flags = u16::from_ne_bytes([msg[6], msg[7]]);
    assert_eq!(flags, 0x0001 | 0x0004); // REQUEST | ACK
    assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 7);
    // nfgenmsg: family/version 0, res_id = queue BE
    assert_eq!(&msg[16..20], &[0, 0, 0, 0]);
    let msg3 = crate::nfqueue::build_open_config(3, 1, 4096);
    assert_eq!(&msg3[18..20], &3u16.to_be_bytes());
    // walk attrs: CMD(1)=BIND, PARAMS(2), MAXLEN(3), FLAGS(5), MASK(4) per enum nfqnl_attr_config
    let mut types = Vec::new();
    let mut off = 20usize;
    while off + 4 <= msg.len() {
        let alen = u16::from_ne_bytes([msg[off], msg[off + 1]]) as usize;
        let atype = u16::from_ne_bytes([msg[off + 2], msg[off + 3]]);
        types.push(atype);
        let payload = &msg[off + 4..off + alen];
        match atype {
            1 => assert_eq!(payload, &[1, 0, 0, 0]), // CFG_CMD_BIND
            2 => {
                assert_eq!(&payload[0..4], &4096u32.to_be_bytes());
                assert_eq!(payload[4], 2); // COPY_PACKET
            }
            3 => assert_eq!(payload, &32768u32.to_be_bytes()), // r202 全端口扩容
            // r165: FAIL_OPEN|CONNTRACK|UID_GID；少 CONNTRACK 则
            // verdict connmark 被内核静默忽略，旁路不生效。
            4 | 5 => assert_eq!(payload, &(1u32 | 2 | 8).to_be_bytes()),
            other => panic!("unexpected attr {other}"),
        }
        off += (alen + 3) & !3;
    }
    assert_eq!(types, vec![1, 2, 3, 5, 4]);
    // r167: EOPNOTSUPP 降级形态 flags/mask 无 CONNTRACK 位
    let msg_nc = crate::nfqueue::build_open_config_ct(0, 7, 4096, false);
    let mut off = 20usize;
    while off + 4 <= msg_nc.len() {
        let alen = u16::from_ne_bytes([msg_nc[off], msg_nc[off + 1]]) as usize;
        let atype = u16::from_ne_bytes([msg_nc[off + 2], msg_nc[off + 3]]);
        if atype == 4 || atype == 5 {
            assert_eq!(&msg_nc[off + 4..off + alen], &(1u32 | 8).to_be_bytes());
        }
        off += (alen + 3) & !3;
    }
}

#[test]
fn queue_open_retryable_errnos() {
    use crate::daemon::queue_open_retryable;
    assert!(queue_open_retryable(Some(crate::sys::EPERM)));
    assert!(queue_open_retryable(Some(crate::sys::EBUSY)));
    assert!(queue_open_retryable(Some(crate::sys::ENODEV)));
    assert!(!queue_open_retryable(Some(crate::sys::EINVAL)));
    assert!(!queue_open_retryable(Some(crate::sys::ETIMEDOUT)));
    assert!(!queue_open_retryable(None));
}

#[test]
fn config_merge_missing_keys() {
    // r111: 61-key config (no QUIC_FILTER) gets only missing defaults,
    // user values preserved, second run is a no-op.
    let d = tmpdir("cfgmerge");
    let pairs = crate::panel::default_config_pairs();
    assert_eq!(pairs.len(), 61); // r219 +LEARN_AI
    let mut body = String::from("# old\nENABLED=0\n");
    for (k, v) in &pairs {
        if k != "QUIC_FILTER" && k != "ENABLED" {
            body.push_str(&format!("{k}={v}\n"));
        }
    }
    std::fs::write(d.join("config"), &body).unwrap();
    assert_eq!(crate::panel::ensure_config_keys(&d.join("config")), 1);
    let text = std::fs::read_to_string(d.join("config")).unwrap();
    assert!(text.contains("QUIC_FILTER=1\n"), "{text}");
    assert!(text.contains("ENABLED=0\n"), "user value kept: {text}");
    assert_eq!(crate::panel::ensure_config_keys(&d.join("config")), 0);
    // missing/empty file: no creation here (config-init owns that)
    assert_eq!(crate::panel::ensure_config_keys(&d.join("nope")), 0);
}

#[test]
fn dns_error_summary_real_errors() {
    let pending: Vec<std::net::SocketAddr> = vec!["119.29.29.29:53".parse().unwrap()];
    let s = crate::fetch::dns_error_summary(
        "cdn.jsdelivr.net",
        1,
        &["upstream 223.5.5.5:53 [egress=plain SELF_MARK: timeout (would block)]".to_string()],
        &pending,
        1280,
        "plain SELF_MARK",
    );
    assert!(s.contains("223.5.5.5"), "{s}");
    assert!(s.contains("119.29.29.29"), "{s}");
    assert!(s.contains("egress=plain SELF_MARK"), "{s}");
    assert!(!s.contains("no upstreams"), "{s}");
    let empty = crate::fetch::dns_error_summary("h", 28, &[], &[], 10, "plain");
    assert!(empty.contains("pool empty"), "{empty}");
}

#[test]
fn boxproxy_decide_state_vs_slow() {
    use crate::panel::boxproxy_decide;
    // diag 02:05: slow absent (older), state present/on (newer)
    assert_eq!(
        boxproxy_decide("absent", 100, "present", 104, "on"),
        ("present".into(), "on".into())
    );
    // fresh slow probe absent after state present: probe wins
    assert_eq!(
        boxproxy_decide("absent", 200, "present", 104, "on"),
        ("absent".into(), "off".into())
    );
    // no timestamps: present wins
    assert_eq!(
        boxproxy_decide("absent", 0, "present", 0, "on"),
        ("present".into(), "on".into())
    );
    assert_eq!(boxproxy_decide("", 0, "", 0, ""), ("absent".into(), "off".into()));
}

#[test]
fn diag_infer_cloud_error() {
    use crate::diag::infer_cloud_error;
    assert_eq!(
        infer_cloud_error("拦截名单下载失败：只拿到 0 条（不足 1000），旧名单保留").0,
        "truncated"
    );
    assert_eq!(infer_cloud_error("fetch error: dns: no upstreams").0, "network");
    assert_eq!(infer_cloud_error("timeout (would block)").0, "timeout");
    assert!(!infer_cloud_error("whatever").1.is_empty());
}

#[test]
fn diag_recovered_cloud_line() {
    use crate::diag::is_recovered_cloud_line;
    // vc302 形态：api 单线路超时、cloud 最终 ok -> 已恢复不报异常。
    let api_timeout = "2026-12-17 17:30:00 cloud update: block via api (direct) failed kind=timeout http=000 rc=28 下载超时（connect 6s / max 20s，弱网或线路不通）";
    assert!(is_recovered_cloud_line(api_timeout, true));
    // cloud 非 ok 时不降级。
    assert!(!is_recovered_cloud_line(api_timeout, false));
    assert!(is_recovered_cloud_line(
        "cloud update: meta fetch failed kind=timeout, full download",
        true
    ));
    assert!(is_recovered_cloud_line(
        "cloud update: curl transport failed rc=28 remote=none, retry builtin fetch https://x",
        true
    ));
    assert!(is_recovered_cloud_line(
        "cloud update: block via fastly (direct) parse failed: boom, next mirror",
        true
    ));
    // 整轮级事件与无关错误不降级。
    assert!(!is_recovered_cloud_line(
        "cloud update: watchdog timeout after 300s, killing update process tree (main=1), lists kept",
        true
    ));
    assert!(!is_recovered_cloud_line(
        "cloud update: recovered stale running (pid=1 age=900s) -> fail",
        true
    ));
    assert!(!is_recovered_cloud_line("daemon panic: something failed", true));
}

#[test]
fn config_normalize_r116_dirty_tail() {
    // diag 0250 形态：尾部多次缺键注释、MONET/PANEL_ACCENT 残留、
    // IPBLK_MODE=2 散在尾部。规范化后顺序规范、值保留、残留清掉。
    let d = tmpdir("cfgnorm116");
    let body = "# nora-adblockd 配置（Rust 生成，面板开关改这里）\nENABLED=1\nMONET=1\nPANEL_ACCENT=\nPANEL_PORT=8899\n# 缺键补齐（新版默认键，已有值不动）\nPANEL_BG=aurora\n# 缺键补齐（新版默认键，已有值不动）\nIPBLK_MODE=2\nQUIC_MODE=2\nIPBLOCK_ENABLE=1\n# 缺键补齐（新版默认键，已有值不动）\nQUIC_FILTER=1\n";
    std::fs::write(d.join("config"), body).unwrap();
    crate::panel::ensure_config_keys(&d.join("config"));
    let text = std::fs::read_to_string(d.join("config")).unwrap();
    assert!(!text.contains("MONET"), "{text}");
    assert!(!text.contains("PANEL_ACCENT"), "{text}");
    assert!(!text.contains("缺键补齐"), "{text}");
    assert!(text.contains("IPBLK_MODE=2\n"), "mode kept: {text}");
    assert!(text.contains("QUIC_MODE=2\n"), "{text}");
    assert!(text.contains("IPBLOCK_ENABLE=1\n"), "{text}");
    assert!(text.contains("PANEL_PORT=8899\n"), "unknown kept: {text}");
    // 规范顺序：IPBLK_MODE 在 IPBLOCK_ENABLE 之前、未知键附尾
    assert!(text.find("IPBLK_MODE=").unwrap() < text.find("IPBLOCK_ENABLE=").unwrap());
    assert!(text.find("PANEL_PORT=").unwrap() > text.find("WIFI_CAPTIVE_FIX=").unwrap());
    // 幂等
    let before = text.clone();
    assert_eq!(crate::panel::ensure_config_keys(&d.join("config")), 0);
    assert_eq!(std::fs::read_to_string(d.join("config")).unwrap(), before);
    // 只有派生键的旧配置不降档
    std::fs::write(d.join("config"), "ENABLED=1\nQUIC_MODE=2\n").unwrap();
    crate::panel::ensure_config_keys(&d.join("config"));
    let text = std::fs::read_to_string(d.join("config")).unwrap();
    assert!(text.contains("IPBLK_MODE=2\n"), "derive mode: {text}");
}

#[test]
fn dot_rule_multiport_and_captive_bypass() {
    // r168 诊断 1457: multiport 形态 853 必须认, 1853 不能误认。
    assert!(chain_has_dot_rule("-A NORA_ADBLOCK -p tcp -m multiport --dports 443,8443,853 -j NFQUEUE"));
    assert!(chain_has_dot_rule("-A NORA_ADBLOCK -p tcp --dport 853 -j NFQUEUE"));
    assert!(!chain_has_dot_rule("-A NORA_ADBLOCK -p tcp -m multiport --dports 443,1853 -j NFQUEUE"));
    assert!(!chain_has_dot_rule("-A NORA_ADBLOCK -p tcp --dport 443 -j NFQUEUE"));
    // captive IP bypass mark 规则: Box 在 + 开关开才装, 在 SNI 队列前。
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    let ips: Vec<std::net::IpAddr> = vec!["203.0.113.7".parse().unwrap()];
    let cmds = setup_commands_app_mp_captive(&cfg, &[0, 10381], true, false, &[], true, false, &ips, true);
    let all = cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    let mark = format!("-d 203.0.113.7 -j MARK --set-xmark {CAPTIVE_BYPASS_MARK}/{CAPTIVE_BYPASS_MASK}");
    assert!(all.contains(&mark), "{all}");
    assert!(all.find(&mark).unwrap() < all.rfind("--queue-num 1").unwrap(), "{all}");
    cfg.wifi_captive_fix = false;
    let off = setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, false, &ips, true);
    assert!(!off.iter().any(|c| c.join(" ").contains("203.0.113.7")));
    assert_eq!(crate::panel::parse_ipt_count("12345"), 12345);
    assert_eq!(crate::panel::parse_ipt_count("12K"), 12000);
    assert_eq!(crate::panel::parse_ipt_count("3M"), 3000000);
}

#[test]
fn connbytes_queue_limit_and_box_dns_exempt() {
    // r170/r171: connbytes 开时 SNI 队列带 0:24、QUIC 三处带
    // 0:16; 关时无 connbytes 旧形态。r171: Box 在 +
    // capture_root 时只有非 root exempt uid (Box app) 在 DNS
    // 队列前 CONNMARK+RETURN, uid0 (netd 代发应用 DNS) 回队列
    // 判定, 不再整段豁免 (诊断 1600 DNS 队列计数 0)。
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    cfg.doh_filter = true;
    cfg.quic_mode = 2;
    assert!(cfg.dns_filter && cfg.dns_capture_root);
    let flat = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");

    let on = setup_commands_app_mp_captive(&cfg, &[0, 10381], true, false, &[], true, true, &[], true);
    let on_all = flat(&on);
    let sni_line = on_all.lines().find(|l| l.contains("--queue-num 1")).unwrap();
    assert!(
        sni_line.contains("-m connbytes --connbytes 0:24 --connbytes-dir original --connbytes-mode packets"),
        "{sni_line}"
    );
    // r171 Box DNS 豁免收窄: uid0 无 CONNMARK/早 RETURN, DNS
    // 队列0 在 uid0 exempt RETURN 之前 (capture_root 生效);
    // Box app uid 10381 仍 CONNMARK+RETURN 在队列之前。
    let dns_q = on_all.find("--queue-num 0").unwrap();
    // r172: uid0 DNS 豁免只剩带 proxy/SELF mark 的核心出口
    // (mark+uid0 双认); 无 mark 的 uid0 (netd 代发应用 DNS)
    // 不得 CONNMARK 豁免, 必须进队列判定。
    for l in on_all.lines().filter(|l| l.contains("--uid-owner 0 -j CONNMARK")) {
        assert!(l.contains("--mark "), "bare uid0 dns exempt: {l}");
    }
    let uid0_ret = on_all.rfind("-m owner --uid-owner 0 -j RETURN").unwrap();
    assert!(dns_q < uid0_ret, "capture_root queue before uid0 return: {on_all}");
    let cm = on_all
        .find(&format!("--uid-owner 10381 -j CONNMARK --set-xmark {CONN_MARK_PROXY_DNS}/4294967295"))
        .unwrap();
    let ret = cm + on_all[cm..].find("-m owner --uid-owner 10381 -j RETURN").unwrap();
    assert!(cm < ret && ret < dns_q, "box app dns exempt order: {on_all}");

    // connbytes 关 + Box 不在: 无 connbytes、无 Box DNS 豁免段
    // (uid0 只剩 DNS 队列之后的 exempt RETURN)
    let off = setup_commands_app_mp_captive(&cfg, &[0, 10381], false, false, &[], true, false, &[], true);
    let off_all = flat(&off);
    assert!(!off_all.contains("connbytes"), "{off_all}");
    for l in off_all.lines().filter(|l| l.contains("--uid-owner 0 -j CONNMARK")) {
        assert!(l.contains("--mark "), "bare uid0 dns exempt: {l}");
    }
    assert!(!off_all.contains("10381"), "box absent skips non-root exempt: {off_all}");
    let dns_q = off_all.find("--queue-num 0").unwrap();
    let ret = off_all.rfind("-m owner --uid-owner 0 -j RETURN").unwrap();
    assert!(dns_q < ret, "capture_root before exempt when box absent: {off_all}");

    // QUIC: 通用规则 connbytes 0:16; 关时无
    let rej_on = reject_commands_app_mp(&cfg, &[0], true, false, &[], true, true);
    let rej_on_all = flat(&rej_on);
    let quic_line = rej_on_all.lines().find(|l| l.contains("--queue-num 2")).unwrap();
    assert!(
        quic_line.contains("-m connbytes --connbytes 0:16 --connbytes-dir original --connbytes-mode packets"),
        "{quic_line}"
    );
    let rej_off = reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false);
    assert!(!flat(&rej_off).contains("connbytes"));

    // QUIC app-allow uid + mark 两处同样带 0:16
    let app = vec![nora_adblock_engine::AppRuleEntry {
        pkgs: vec!["com.example.app".into()],
        uid: 10359,
        mode: nora_adblock_engine::app::AppRuleMode::Allow,
    }];
    let rej_app = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &app, true, true));
    let quic_lines: Vec<&str> = rej_app.lines().filter(|l| l.contains("--queue-num 2")).collect();
    assert_eq!(quic_lines.len(), 7, "{rej_app}"); // r202 +全端口一条
    assert!(quic_lines.iter().all(|l| l.contains("--connbytes 0:16")), "{rej_app}");
}

#[test]
fn captive_mark_no_early_return_and_merge() {
    // r171 诊断 1600: captive MARK 命中后旧链 proxy-mark RETURN
    // 早放行, 共 IP 流量逃 SNI/QUIC 判定。fix 开 + Box 在时
    // mangle/REJ 都不得有 captive mark (33554432) 的 RETURN,
    // 但 captive MARK 规则与其它 proxy mark RETURN 保留;
    // fix 关恢复旧 RETURN。
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    cfg.doh_filter = true;
    cfg.quic_mode = 2;
    assert!(cfg.wifi_captive_fix);
    let flat = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    let ips: Vec<std::net::IpAddr> = vec!["203.0.113.7".parse().unwrap()];
    let on = flat(&setup_commands_app_mp_captive(&cfg, &[0, 10381], true, false, &[], true, true, &ips, true));
    assert!(on.contains("-d 203.0.113.7 -j MARK"), "{on}");
    assert!(
        !on.contains(&format!("--mark {CAPTIVE_BYPASS_MARK}/{CAPTIVE_BYPASS_MARK} -j RETURN")),
        "captive mark must not early-return: {on}"
    );
    assert!(on.contains("--mark 16777216/16777216 -m owner --uid-owner 0 -j RETURN"), "{on}");
    assert!(!on.contains("--mark 16777216/16777216 -j RETURN"), "app proxy-marked packets must be judged: {on}");
    assert!(on.contains("--mark 50331648/50331648 -m owner --uid-owner 0 -j RETURN"), "{on}");
    // SNI 队列在 captive MARK 之后 (打标包进队列判定)
    let mark_pos = on.find("203.0.113.7").unwrap();
    let sni_pos = on.find("--queue-num 1").unwrap();
    assert!(mark_pos < sni_pos, "{on}");
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, true));
    assert!(
        !rej.contains(&format!("--mark {CAPTIVE_BYPASS_MARK}/{CAPTIVE_BYPASS_MARK} -j RETURN")),
        "rej captive mark must not early-return: {rej}"
    );
    assert!(rej.contains("--mark 16777216/16777216 -m owner --uid-owner 0 -j RETURN"), "{rej}");
    assert!(!rej.contains("--mark 16777216/16777216 -j RETURN"), "app QUIC must reach queue: {rej}");
    // fix 关: 旧 RETURN 恢复, 无 captive MARK 规则
    cfg.wifi_captive_fix = false;
    let off = flat(&setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, true, &ips, true));
    assert!(!off.contains("203.0.113.7"), "{off}");
    assert!(
        off.contains(&format!("--mark {CAPTIVE_BYPASS_MARK}/{CAPTIVE_BYPASS_MARK} -m owner --uid-owner 0 -j RETURN")),
        "{off}"
    );
    // 探测域名放行判定: 本体+子域放行, 仿冒后缀不放行
    assert!(is_captive_domain("conn1.oppomobile.com"));
    assert!(is_captive_domain("CONN2.OPPOMOBILE.COM."));
    assert!(is_captive_domain("x.connectivitycheck.coloros.com"));
    assert!(!is_captive_domain("conn1.oppomobile.com.evil.example"));
    assert!(!is_captive_domain("evilconn1.oppomobile.com"));
    assert!(!is_captive_domain("ads.example.com"));
    // IP 并集合并: 新优先, 旧补位, 上限截断, 去重排序
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let merged = merge_captive_ips(
        &[ip("203.0.113.1"), ip("203.0.113.2")],
        &[ip("203.0.113.2"), ip("198.51.100.9")],
        32,
    );
    assert_eq!(merged, vec![ip("198.51.100.9"), ip("203.0.113.1"), ip("203.0.113.2")]);
    let capped = merge_captive_ips(&[ip("203.0.113.1")], &[ip("198.51.100.9"), ip("192.0.2.5")], 2);
    assert_eq!(capped, vec![ip("192.0.2.5"), ip("198.51.100.9")]);
}

#[test]
fn supplement_block_beats_cloud_white() {
    // r172 内置补充遥测域判定同 user_block, 云白名单放行也拦;
    // r174 起单独计数, 我的名单为空时 user_block 必须为 0。
    // user 白可救回; safety 探测域不受影响。
    let d = tmpdir("supplement");
    std::fs::write(d.join("lists/whitelist.txt"), "@@||hicloud.com^\n@@||data.mistat.xiaomi.com^\n").unwrap();
    std::fs::write(d.join("lists/user_blocklist.txt"), "").unwrap();
    std::fs::write(d.join("lists/user_whitelist.txt"), "").unwrap();
    std::fs::write(d.join("lists/safety_whitelist.txt"), "connectivitycheck.platform.hicloud.com\n").unwrap();
    std::fs::write(d.join("lists/blocklist.txt"), "||ads.example.com^\n").unwrap();
    std::fs::write(d.join("lists/doh_hosts.txt"), "").unwrap();
    let lm = crate::lists::ListManager::new(&d);
    lm.reload_if_changed();
    let e = lm.engine();
    assert!(e.blocked("metrics.data.hicloud.com", 0));
    assert!(e.blocked("data.mistat.india.xiaomi.com", 0));
    assert!(!e.blocked("connectivitycheck.platform.hicloud.com", 0));
    assert!(!e.blocked("www.hicloud.com", 0));
    assert_eq!(e.counts().user_block, 0);
    assert_eq!(e.counts().supplement, 19);
    assert!(e.blocked("minigame3-normal-lf.zijieapi.com", 0));
    assert!(e.blocked("lf26-mgsdk-sign.dailygn.com", 0));
}

#[test]
fn business_name_not_killed_by_wildcard_or_cname_r212() {
    // 诊断1513: bytelink 业务域被通配/CNAME 目标连坐概率断网;
    // log 广告子域与 minigame 补充拦截照拦。
    let d = tmpdir("business212");
    std::fs::write(d.join("lists/whitelist.txt"), "").unwrap();
    std::fs::write(d.join("lists/user_blocklist.txt"), "").unwrap();
    std::fs::write(d.join("lists/user_whitelist.txt"), "").unwrap();
    std::fs::write(d.join("lists/safety_whitelist.txt"), "").unwrap();
    std::fs::write(d.join("lists/blocklist.txt"),
        "||bytelink100-ws-hl.amemv.com.gtm.byte008.com^\n||log.zijieapi.com^\n").unwrap();
    std::fs::write(d.join("lists/block_wildcard.txt"), "*bytelink*\n*vc*brain*\n").unwrap();
    std::fs::write(d.join("lists/doh_hosts.txt"), "").unwrap();
    let lm = crate::lists::ListManager::new(&d);
    lm.reload_if_changed();
    let e = lm.engine();
    assert!(!e.blocked("bytelink100-ws-hl.amemv.com", 0));
    assert!(!e.blocked("vc-brain.ndcpp.com", 0));
    assert!(e.blocked("log.zijieapi.com", 0));
    assert!(e.blocked("minigame5-normal-lq.zijieapi.com", 0));
    let allow = nora_adblock_engine::app::AppAllowSync::new();
    let v = e.judge_dns_response(
        &["bytelink100-ws-hl.amemv.com"], &[1],
        &[nora_adblock_engine::ChainTarget {
            name: "bytelink100-ws-hl.amemv.com.gtm.byte008.com",
            kind: nora_adblock_engine::ChainKind::Cname }],
        &allow, 0);
    assert!(!v.blocked);
    // 非业务 QNAME 的 CNAME 连坐照常拦。
    let v2 = e.judge_dns_response(
        &["www.example.com"], &[1],
        &[nora_adblock_engine::ChainTarget {
            name: "bytelink100-ws-hl.amemv.com.gtm.byte008.com",
            kind: nora_adblock_engine::ChainKind::Cname }],
        &allow, 0);
    assert!(v2.blocked);
}

#[test]
fn neg_dst_unsupported_queues_5353_5355_plain() {
    // caps 不支持 negated-dst: 出站 dport/入站 sport 5353/5355
    // 生成无否定版照常入队, 不整条丢; 支持时保持否定组播版。
    let cfg = Config::default();
    assert!(cfg.dns_filter);
    let flat = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    let plain = flat(&setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, false, &[], false));
    assert!(plain.contains("-p udp --dport 5353 -j NFQUEUE --queue-num 0"), "{plain}");
    assert!(plain.contains("-p udp --dport 5355 -j NFQUEUE --queue-num 0"), "{plain}");
    assert!(!plain.contains("! -d"), "no negated dst when unsupported: {plain}");
    let plain_in = flat(&inbound_commands(&cfg, true, false, false));
    assert!(plain_in.contains("-p udp --sport 5353 -j NFQUEUE --queue-num 3"), "{plain_in}");
    assert!(plain_in.contains("-p udp --sport 5355 -j NFQUEUE --queue-num 3"), "{plain_in}");
    assert!(!plain_in.contains("! -d"), "{plain_in}");
    // v6 同口径
    let plain6 = flat(&setup_commands_app_mp_captive(&cfg, &[0], true, true, &[], true, false, &[], false));
    assert!(plain6.contains("-p udp --dport 5353 -j NFQUEUE"), "{plain6}");
    assert!(!plain6.contains("! -d"), "{plain6}");
    // 支持时否定版不变 (条数与无否定版相等, 校验计数同口径)
    let neg = setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, false, &[], true);
    let neg_all = flat(&neg);
    assert!(neg_all.contains("-p udp ! -d 224.0.0.0/4 --dport 5353 -j NFQUEUE"), "{neg_all}");
    assert!(neg_all.contains("-p udp ! -d 224.0.0.0/4 --dport 5355 -j NFQUEUE"), "{neg_all}");
    let plain_cmds = setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, false, &[], false);
    assert_eq!(neg.len(), plain_cmds.len());
    assert_eq!(
        inbound_commands(&cfg, true, false, true).len(),
        inbound_commands(&cfg, true, false, false).len()
    );
}

#[test]
fn doq_853_784_queued_when_dot_or_doh() {
    // 853/784 入队条件 dot||doh: 只开 DoH 也进 QUIC 队列;
    // 两者都关不入队 (不误伤普通 UDP853/784)。
    let flat = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    let mut cfg = Config::default();
    cfg.quic_mode = 2;
    cfg.dot_filter = false;
    cfg.doh_filter = true;
    assert!(crate::rules::quic_judge_ports(&cfg).contains(&853));
    assert!(crate::rules::quic_judge_ports(&cfg).contains(&784));
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    assert!(
        rej.contains("--dports 8001,8082,8088,8090,8444,8880,9001,9090,10080,10443,853,784"),
        "doh-only must queue 853/784: {rej}"
    );
    cfg.doh_filter = false;
    cfg.dot_filter = true;
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    assert!(rej.contains(",853,784"), "dot-only must queue 853/784: {rej}");
    cfg.dot_filter = false;
    assert!(!crate::rules::quic_judge_ports(&cfg).contains(&853));
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    let qline = rej.lines().find(|l| l.contains("--queue-num 2")).unwrap();
    assert!(!qline.contains("853") && !qline.contains("784"), "{qline}");
}

#[test]
fn r200_lists_precheck_no_clone_when_unchanged() {
    // r200: 文件全未变 reload 早退且不换 engine 快照
    // (Arc 同一指针 = 没深克隆); 小名单/temp_allow 变
    // 照常重载; supplement 首轮已加。
    let d = tmpdir("r200-lists");
    for (f, body) in [
        ("blocklist.txt", "||ads.example.com^\n"),
        ("whitelist.txt", ""),
        ("user_blocklist.txt", ""),
        ("user_whitelist.txt", ""),
        ("safety_whitelist.txt", ""),
        ("doh_hosts.txt", ""),
        ("block_wildcard.txt", ""),
        ("allow_wildcard.txt", ""),
    ] {
        std::fs::write(d.join("lists").join(f), body).unwrap();
    }
    let lm = crate::lists::ListManager::new(&d);
    assert!(lm.reload_if_changed(), "首轮必重载 (supplement)");
    let e1 = lm.engine();
    assert_eq!(e1.counts().supplement, 19);
    assert!(!lm.reload_if_changed(), "全未变应早退");
    assert!(!lm.reload_small_if_changed(false), "小名单未变应早退");
    assert!(std::sync::Arc::ptr_eq(&e1, &lm.engine()), "未变不得换快照/深克隆");
    // 小名单变化 (尺寸变) 照常重载
    std::fs::write(d.join("lists/user_blocklist.txt"), "||mine.example.com^\n").unwrap();
    assert!(lm.reload_small_if_changed(false));
    assert!(lm.engine().blocked("mine.example.com", 0));
    assert!(!lm.reload_small_if_changed(false));
    // temp_allow 出现/消失照常重载 (签名预检不漏)
    let exp = crate::sys::now_unix() + 3600;
    std::fs::write(d.join("temp_allow.tsv"), format!("ads.example.com {exp}\n")).unwrap();
    assert!(lm.reload_small_if_changed(false), "temp_allow 新增应重载");
    assert!(!lm.engine().blocked("ads.example.com", crate::sys::now_unix()));
    assert!(!lm.reload_small_if_changed(false));
    std::fs::remove_file(d.join("temp_allow.tsv")).unwrap();
    assert!(lm.reload_small_if_changed(false), "temp_allow 消失应重载");
    assert!(lm.engine().blocked("ads.example.com", crate::sys::now_unix()));
}

#[test]
fn r200_mode1_doq_reject_and_exempt_same_set() {
    // r200: mode1 拒绝集含 853/784 (dot||doh), 豁免同集,
    // 校验 want 同口径; 两者都关不拒 853/784。
    let flat = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    let mut cfg = Config::default();
    cfg.quic_mode = 1;
    cfg.dot_filter = false;
    cfg.doh_filter = true;
    assert!(crate::rules::quic_reject_ports(&cfg).contains(&853));
    assert!(crate::rules::quic_reject_ports(&cfg).contains(&784));
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    assert!(
        rej.contains("--dports 8001,8082,8088,8090,8444,8880,9001,9090,10080,10443,853,784 -j REJECT"),
        "mode1 doh-only must reject 853/784: {rej}"
    );
    let mut caps = crate::ipt::all_family_caps();
    caps.multiport = true;
    // 27 端口 multiport 分片 = 2 条 (无 app/doh 网段时)
    cfg.doh_filter = true;
    let want_doh = crate::ipt::reject_rule_want_caps(&cfg, &[], false, &caps);
    cfg.doh_filter = false;
    cfg.dot_filter = false;
    assert!(!crate::rules::quic_reject_ports(&cfg).contains(&853));
    let rej = flat(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    assert!(!rej.contains("853"), "dot/doh 都关不拒 853: {rej}");
    let want_plain = crate::ipt::reject_rule_want_caps(&cfg, &[], false, &caps);
    assert_eq!(want_doh, want_plain, "27 vs 25 端口同为 2 分片");
    // 逐端口形态 want 随端口数变
    caps.multiport = false;
    cfg.doh_filter = true;
    assert_eq!(crate::ipt::reject_rule_want_caps(&cfg, &[], false, &caps), 27);
}

#[test]
fn r200_reject_unsupported_rewrites_drop() {
    // r200: REJECT 不支持改写 DROP 不丢规则, want/计数同口径。
    let mut args: Vec<String> = ["-p", "udp", "--dport", "443", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"]
        .iter().map(|s| s.to_string()).collect();
    assert!(crate::ipt::rewrite_reject_to_drop(&mut args));
    assert_eq!(args.join(" "), "-p udp --dport 443 -j DROP");
    let mut cfg = Config::default();
    cfg.quic_mode = 1;
    cfg.doh_filter = false;
    cfg.dot_filter = false;
    let mut caps = crate::ipt::all_family_caps();
    caps.multiport = true;
    let want_reject = crate::ipt::reject_rule_want_caps(&cfg, &[], false, &caps);
    caps.reject = false;
    assert_eq!(crate::ipt::reject_rule_want_caps(&cfg, &[], false, &caps), want_reject);
    assert_eq!(crate::ipt::reject_target(&caps), "DROP");
    let listing = "-A NORA_ADBLOCK_REJ -m connmark --mark 1/4294967295 -j DROP\n\
                   -A NORA_ADBLOCK_REJ -p udp -m multiport --dports 443,8443 -j DROP\n\
                   -A NORA_ADBLOCK_REJ -p udp -m multiport --dports 4433 -j DROP\n";
    assert_eq!(crate::ipt::count_reject_rules(listing, &caps), 2, "connmark DROP 不计");
}

#[test]
fn r200_ipblk_guard_ports_align_quic_25() {
    // r200: IP 层 25 端口与 QUIC 表一致, multiport 15+10 分片。
    assert_eq!(crate::ipblk::GUARD_PORTS.as_slice(), crate::rules::QUIC_PORTS);
    assert_eq!(crate::ipblk::SCOPE_ITEMS.len(), 50);
    let chunks = crate::ipblk::guard_port_chunks();
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].split(',').count(), 15);
    assert_eq!(chunks[1].split(',').count(), 10);
    assert!(crate::ipblk::SCOPE.contains("r200"));
    for (proto, port) in crate::ipblk::SCOPE_ITEMS {
        assert!(crate::rules::QUIC_PORTS.contains(&port), "{proto} {port}");
    }
}

#[test]
fn r200_ech_fallback_port_gates() {
    // r200: 兜底扩 80/3128/853/784 门控 sni/dot/doh。
    let mut cfg = Config::default(); // sni on, dot/doh off
    assert!(crate::rules::ech_fallback_port_ok(443, &cfg));
    assert!(crate::rules::ech_fallback_port_ok(80, &cfg));
    assert!(crate::rules::ech_fallback_port_ok(3128, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(853, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(784, &cfg));
    cfg.sni_filter = false;
    assert!(!crate::rules::ech_fallback_port_ok(443, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(80, &cfg));
    cfg.doh_filter = true;
    assert!(crate::rules::ech_fallback_port_ok(80, &cfg));
    assert!(crate::rules::ech_fallback_port_ok(784, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(853, &cfg));
    cfg.dot_filter = true;
    assert!(crate::rules::ech_fallback_port_ok(853, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(53, &cfg));
    // 学习侧不扩: 80/853/3128/784 都不是 https 学习口
    for p in [80u16, 853, 3128, 784] {
        assert!(!crate::rules::is_https_port(p));
    }
}

#[test]
fn r202_allport_rules_gates() {
    // connbytes: TCP/UDP 全端口一条, 排除 DNS(/NTP)
    let t = crate::rules::allport_tcp_rules(true, false, true);
    assert_eq!(t.len(), 1);
    assert!(t[0].join(" ").contains("! --dports 53,5353,5355"));
    assert!(t[0].join(" ").contains("connbytes"));
    let u = crate::rules::allport_udp_rules(true, true);
    assert_eq!(u.len(), 1);
    assert!(u[0].join(" ").contains("53,5353,5355,123"));
    // 无 connbytes: TCP 靠 string 预筛两条, UDP 不装
    let t2 = crate::rules::allport_tcp_rules(false, true, true);
    assert_eq!(t2.len(), 2);
    assert!(t2[0].join(" ").contains("|160301|"));
    assert!(crate::rules::allport_udp_rules(false, true).is_empty());
    // 两者皆无: 不装全端口 (维持端口表)
    assert!(crate::rules::allport_tcp_rules(false, false, true).is_empty());
    // r207: ECH 兜底收回表外端口, 恢复显式端口表;
    // 已知 alt 口保留, 53/123 恒 false (sni 全开也不认)
    let mut cfg = Config::default();
    cfg.dot_filter = true;
    cfg.doh_filter = true;
    assert!(!crate::rules::ech_fallback_port_ok(5222, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(53, &cfg));
    assert!(!crate::rules::ech_fallback_port_ok(123, &cfg));
    assert!(crate::rules::ech_fallback_port_ok(10443, &cfg));
    assert!(crate::rules::ech_fallback_port_ok(8443, &cfg));
}

#[test]
fn r207_quic_gating_and_allport_guards() {
    use crate::handlers::{quic_ech_fallback_eligible, quic_heuristic_drop};
    // ECH 兜底门控: 只 QUIC 口 + 长头形态
    assert!(quic_ech_fallback_eligible(443, &[0xc0, 0, 0, 0, 1]));
    assert!(quic_ech_fallback_eligible(8443, &[0xc3, 0, 0, 0, 1]));
    assert!(!quic_ech_fallback_eligible(5222, &[0xc0, 0, 0, 0, 1]), "表外端口不查兜底");
    assert!(!quic_ech_fallback_eligible(443, &[0x40, 1, 2, 3]), "短头不查兜底");
    assert!(!quic_ech_fallback_eligible(443, &[0x80, 1, 2, 3]), "无固定位自定义载荷不查");
    assert!(!quic_ech_fallback_eligible(443, &[]));
    // 分片启发式: 只 QUIC 口 + 长头首片丢, 其余放行
    assert!(quic_heuristic_drop(443, true, &[0xc0, 0, 0, 0, 1]));
    assert!(!quic_heuristic_drop(5222, true, &[0xc0, 0, 0, 0, 1]), "表外分片放行");
    assert!(!quic_heuristic_drop(443, true, &[0x40, 1, 2, 3]), "短头分片放行");
    assert!(!quic_heuristic_drop(443, false, &[0xc0, 0, 0, 0, 1]), "v1 长头不启发式丢");
    // 未知版本长头强形态 (512+ 填充) 只 QUIC 口丢
    let mut unk = vec![0u8; 512];
    unk[0] = 0xc0;
    unk[1..5].copy_from_slice(&0x51303530u32.to_be_bytes()); // draft 版号形态
    unk[5] = 8;
    assert!(quic_heuristic_drop(443, false, &unk));
    assert!(!quic_heuristic_drop(5222, false, &unk), "表外未知版本放行");

    // allport 前 connmark 守卫: 443 判完不再二次入队。
    // mangle (connbytes 开): allport TCP 行紧跟两条守卫之后
    let mut cfg = Config::default();
    cfg.quic_mode = 2;
    let lines = |cmds: &[Vec<String>]| cmds.iter().map(|c| c.join(" ")).collect::<Vec<_>>();
    let allow_g = format!("-m connmark --mark {CONN_MARK_ALLOW}/4294967295 -j RETURN");
    let block_g = format!("-m connmark --mark {CONN_MARK_BLOCK}/4294967295 -j DROP");
    let mangle = lines(&setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, true, &[], true));
    let ap = mangle.iter().position(|l| l.contains("! --dports 53,5353,5355") && l.contains("--queue-num 1")).unwrap();
    assert!(mangle[ap - 2].contains(&allow_g), "{}", mangle[ap - 2]);
    assert!(mangle[ap - 1].contains(&block_g), "{}", mangle[ap - 1]);
    // 链头 + allport 前各一份
    assert_eq!(mangle.iter().filter(|l| l.contains(&allow_g)).count(), 2);
    assert_eq!(mangle.iter().filter(|l| l.contains(&block_g)).count(), 2);
    // filter REJ 同口径
    let rej = lines(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, true));
    let ap = rej.iter().position(|l| l.contains("53,5353,5355,123") && l.contains("--queue-num 2")).unwrap();
    assert!(rej[ap - 2].contains(&allow_g), "{}", rej[ap - 2]);
    assert!(rej[ap - 1].contains(&block_g), "{}", rej[ap - 1]);
    assert_eq!(rej.iter().filter(|l| l.contains(&allow_g)).count(), 2);
    assert_eq!(rej.iter().filter(|l| l.contains(&block_g)).count(), 2);
    // app 非空: 守卫带 app mark 例外 (同链头口径)
    let app = vec![nora_adblock_engine::AppRuleEntry {
        pkgs: vec!["com.example.app".into()],
        uid: 10359,
        mode: nora_adblock_engine::app::AppRuleMode::Allow,
    }];
    let rej_app = lines(&reject_commands_app_mp(&cfg, &[0], true, false, &app, true, true));
    let ap = rej_app.iter().position(|l| l.contains("53,5353,5355,123")).unwrap();
    assert!(rej_app[ap - 2].contains(&format!("! --mark {APP_BLOCK_MARK}/{APP_BLOCK_MARK} -j RETURN")), "{}", rej_app[ap - 2]);
    assert!(rej_app[ap - 1].contains(&format!("! --mark {APP_ALLOW_MARK}/{APP_ALLOW_MARK} -j DROP")), "{}", rej_app[ap - 1]);
    // allport 不装时不加守卫 (只剩链头一份)
    let mangle_off = lines(&setup_commands_app_mp_captive(&cfg, &[0], true, false, &[], true, false, &[], true));
    assert_eq!(mangle_off.iter().filter(|l| l.contains(&allow_g)).count(), 1);
    let rej_off = lines(&reject_commands_app_mp(&cfg, &[0], true, false, &[], true, false));
    assert_eq!(rej_off.iter().filter(|l| l.contains(&allow_g)).count(), 1);
}

#[test]
fn r220_peak_defer_bounds() {
    use crate::daemon::Daemon;
    assert!(Daemon::peak_defer(200, 1000, 1100, 300));
    assert!(!Daemon::peak_defer(150, 1000, 1100, 300), "阈值内不推迟");
    assert!(!Daemon::peak_defer(200, 1000, 1300, 300), "超上限必落");
    assert!(!Daemon::peak_defer(200, 0, 1100, 300));
}

#[test]
fn r220_proc_residue_never_foreign() {
    use crate::ipt::{classify_proc_residue, ProcResidue};
    let argv = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    // Box/netd/系统永不碰, 哪怕龄再大/孤儿。
    for comm in ["netd", "mihomo", "system_server", "ksud"] {
        assert_eq!(classify_proc_residue(comm, &argv(&["iptables-restore"]), "iptables-restore NORA_X", "/system/bin/x", 1, 9999.0, false, false), None, "{comm}");
    }
    // Box 的 restore (无 NORA_/父非自家/非孤儿) 不碰; 孤儿自家 restore 15s 清。
    assert_eq!(classify_proc_residue("iptables-restor", &argv(&["iptables-restore"]), "iptables-restore", "", 500, 9999.0, false, false), None);
    assert_eq!(classify_proc_residue("iptables-restor", &argv(&["iptables-restore"]), "iptables-restore -n", "", 1, 20.0, false, false), None, "孤儿但无 NORA_ 不认");
    assert_eq!(classify_proc_residue("iptables-restor", &argv(&["iptables-restore"]), "iptables-restore NORA_AD", "", 1, 20.0, false, false), Some(ProcResidue::Restore));
    // iptables 龄>30 自家单个清; 8-30 风暴类; 外人长龄不碰。
    assert_eq!(classify_proc_residue("iptables", &argv(&["iptables"]), "iptables -A NORA_X", "", 500, 40.0, false, false), Some(ProcResidue::IptablesStuck));
    assert_eq!(classify_proc_residue("iptables", &argv(&["iptables"]), "iptables -A NORA_X", "", 500, 10.0, false, false), Some(ProcResidue::IptablesStorm));
    assert_eq!(classify_proc_residue("iptables", &argv(&["iptables"]), "iptables -A OTHER", "", 500, 9999.0, false, false), None);
    // 旧守护: exe 已删+非 pidfile+龄>120; 当前守护/pidfile/父活着的一次性不碰。
    let exe_del = "/data/adb/modules/nora_adblock/bin/nora-adblockd-arm64 (deleted)";
    assert_eq!(classify_proc_residue("nora-adblockd", &argv(&["nora-adblockd", "--start"]), "nora-adblockd --start", exe_del, 1, 200.0, false, false), Some(ProcResidue::OldDaemon));
    assert_eq!(classify_proc_residue("nora-adblockd", &argv(&["nora-adblockd", "--start"]), "nora-adblockd --start", exe_del, 1, 200.0, false, true), None, "pidfile 守护不碰");
    assert_eq!(classify_proc_residue("nora-adblockd", &argv(&["nora-adblockd", "--start"]), "nora-adblockd --start", "/data/adb/modules/nora_adblock/bin/nora-adblockd-arm64", 1, 9999.0, false, false), None, "exe 未删长驻不碰");
    assert_eq!(classify_proc_residue("nora-adblockd", &argv(&["nora-adblockd", "fetch"]), "nora-adblockd fetch", exe_del, 1, 400.0, false, false), Some(ProcResidue::OneShot));
    assert_eq!(classify_proc_residue("nora-adblockd", &argv(&["nora-adblockd", "fetch"]), "nora-adblockd fetch", exe_del, 500, 400.0, false, false), None, "父活着不碰");
}

#[test]
fn r220_file_cleanup_protection() {
    use crate::panel::{file_cleanup_class, file_cleanup_protected};
    for name in ["config", "user_whitelist.txt", "user_blocklist.txt",
                 "learnai.tsv", "learnai.stats", "nora-diag-2026.tar.gz",
                 "blocklist.txt", "whitelist.txt", "daemon.log", "ipcache.tsv",
                 "ipverdict_learn.tsv", "custom_sources.txt"] {
        assert!(file_cleanup_protected(name), "{name}");
        assert_eq!(file_cleanup_class(name), None, "{name}");
    }
    assert_eq!(file_cleanup_class("daemon.log.1"), Some(("log", 86400)));
    assert_eq!(file_cleanup_class("daemon.log.3"), Some(("log", 3600)));
    assert_eq!(file_cleanup_class("panel.log"), Some(("log", 3 * 86400)));
    assert_eq!(file_cleanup_class(".cloud_tmp.123"), Some(("temp", 3600)));
    assert_eq!(file_cleanup_class(".panel_core.cache"), Some(("cache", 3600)));
    assert_eq!(file_cleanup_class(".packages_xml.cache"), Some(("cache", 3600)));
    assert!(file_cleanup_class("config.bak").is_some(), "备份删");
    assert!(file_cleanup_class("block_merged.txt").is_some());
    assert!(file_cleanup_class("ipblk.ebpf.state").is_some());
    assert!(file_cleanup_class(".ecom-guard.stamp").is_some());
    assert!(file_cleanup_protected("boxproxy.state"));
    assert!(file_cleanup_protected("app_rules.tsv"));
    assert_eq!(file_cleanup_class("rules.env"), None, "未知文件不删");
}

#[test]
fn r220_ip_memo_invalidate_on_learn() {
    use crate::ipverdict_io::IpVerdictStore;
    let store = IpVerdictStore::new();
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    assert_eq!(store.lookup(ip, 1000), None);
    store.learn(ip, "ads.example.com", true, false, 1000);
    assert_eq!(store.lookup(ip, 1001).as_deref(), Some("ads.example.com"), "学习后 memo 失效");
    store.learn(ip, "www.example.com", false, true, 1002);
    assert_eq!(store.lookup(ip, 1003), None, "allow 否决后 memo 失效");
}
