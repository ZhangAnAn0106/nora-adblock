//! Unit tests (cfg(test) only): ported expectations from the Go daemon.
use crate::config::{load_config, Config};
use crate::daemon::FlowTable;
use crate::detach::detach_should_close;
use crate::ebpf::sanitize;
use crate::fetch::{base64_decode, base64_encode, parse_https_url};
use crate::handlers::build_tcp_reset;
use crate::parsecmd::mirror_rule_line_full;
use crate::rules::{
    inbound_commands, need_reject_app, reject_commands_app, setup_commands_app, APP_ALLOW_MARK,
    APP_BLOCK_MARK, CONN_MARK_ALLOW, CONN_MARK_BLOCK, SELF_MARK,
};
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nora-daemon-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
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
fn ebpf_sanitize() {
    assert_eq!(sanitize("a b=c\td", 100), "a_b_c_d");
    assert_eq!(sanitize("abcdef", 3), "abc");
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
    assert_eq!(SELF_MARK, 0x4E520020);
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
    let inb = inbound_commands(&cfg, false);
    let inb_all = inb.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(inb_all.contains("NORA_ADBLOCK_IN"), "{inb_all}");
    assert!(inb_all.contains("--queue-num 3"), "{inb_all}");
    assert!(need_reject_app(&cfg, &[]));
    let rej = reject_commands_app(&cfg, &[0], true, false, &[]);
    let rej_all = rej.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(rej_all.contains("NORA_ADBLOCK_REJ"), "{rej_all}");
    assert!(rej_all.contains("--queue-num 2"), "quic mode2 queue: {rej_all}");
    // mode1: plain REJECT, no --reject-with
    cfg.ipblk_mode = 1;
    cfg.quic_mode = 1;
    let rej = reject_commands_app(&cfg, &[0], true, false, &[]);
    let rej_all = rej.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
    assert!(rej_all.contains("-j REJECT"), "{rej_all}");
    assert!(!rej_all.contains("--reject-with"), "{rej_all}");
}

#[test]
fn flow_table_basics() {
    let f = FlowTable::new();
    f.put_named(b"k1".to_vec(), true, "ads.example.com");
    let e = f.get_entry(b"k1").unwrap();
    assert!(e.blocked && e.name == "ads.example.com");
    f.put_ttl(b"k2".to_vec(), false, -10);
    assert!(f.get_entry(b"k2").is_none(), "expired entry dropped");
    f.clear();
    assert!(f.get_entry(b"k1").is_none());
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
    let text = std::fs::read_to_string(d.join("blocked_stats")).unwrap();
    assert!(text.contains("total=1\n"), "{text}");
    assert!(text.contains("judged=2\n"), "ech sub-layer not in judged: {text}");
    assert!(text.contains("rules=1000\n"), "{text}");
    assert!(text.contains("whitelist=50\n"), "{text}");
    assert!(text.contains("layer_dns_judged=1\n"), "{text}");
    assert!(text.contains("layer_dns_blocked=1\n"), "{text}");
    assert!(text.contains("layer_ech_blocked=1\n"), "{text}");
    assert!(text.lines().any(|l| l.starts_with("ads.example.com 1 ")), "{text}");
    let hour = std::fs::read_to_string(d.join("hour_stats.tsv")).unwrap();
    assert!(hour.contains("\t2\t1"), "{hour}");
}
