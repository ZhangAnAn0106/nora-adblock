use nora_adblock_engine::app::*;
use nora_adblock_engine::domain::*;
use nora_adblock_engine::engine::*;
use nora_adblock_engine::ipverdict::*;
use nora_adblock_engine::lists::*;
use nora_adblock_engine::wildcard::*;
use std::net::IpAddr;

const NOW: i64 = 1_700_000_000;

fn engine() -> Engine {
    let mut e = Engine::new();
    e.block.add("ads.example.com");
    e.block.add("tracker.net");
    e.white.add("good.ads.example.com");
    e.doh_hosts.add("dns.google");
    e
}

#[test]
fn suffix_and_normalize() {
    let mut s = DomainSet::new();
    assert!(s.add("Example.COM."));
    assert!(!s.add("example.com")); // dup
    assert!(!s.add("com")); // single label poison
    assert!(!s.add("-bad.com"));
    assert!(!s.add("under_score.com"));
    assert!(s.matches("a.b.example.com"));
    assert!(s.matches("EXAMPLE.com."));
    assert!(!s.matches("badexample.com"));
    assert!(!s.matches("example.com.evil.com"));
}

#[test]
fn ladder_priority() {
    let mut e = engine();
    assert!(e.blocked("x.ads.example.com", NOW));
    assert!(!e.blocked("good.ads.example.com", NOW)); // cloud white > cloud block
    assert!(!e.blocked("unlisted.org", NOW));

    // user block beats cloud white
    e.user_block.add("good.ads.example.com");
    assert!(e.blocked("good.ads.example.com", NOW));
    // safety beats user block
    e.safety_white.add("ads.example.com");
    assert!(!e.blocked("x.ads.example.com", NOW));
    assert!(e.explicit_allow("x.ads.example.com", NOW));
    // user white top
    let mut e2 = engine();
    e2.user_block.add("ads.example.com");
    e2.user_white.add("ads.example.com");
    assert!(!e2.blocked("ads.example.com", NOW));
}

#[test]
fn important_and_temp() {
    let mut e = engine();
    e.block_important.add("good.ads.example.com");
    assert!(e.blocked("good.ads.example.com", NOW)); // block-imp > cloud white
    e.white_important.add("good.ads.example.com");
    assert!(!e.blocked("good.ads.example.com", NOW)); // allow-imp > block-imp
    e.user_block.add("good.ads.example.com");
    assert!(e.blocked("good.ads.example.com", NOW)); // user block > allow-imp

    let mut e = engine();
    e.temp_allow.insert("ads.example.com".into(), NOW + 600);
    assert!(!e.blocked("x.ads.example.com", NOW)); // temp rescues cloud
    assert!(e.blocked("x.ads.example.com", NOW + 601)); // expired
    e.user_block.add("ads.example.com");
    assert!(e.blocked("x.ads.example.com", NOW)); // never over user block
    assert!(e.explicit_allow("x.ads.example.com", NOW)); // but explicit counts
}

#[test]
fn doh_ladder() {
    let mut e = engine();
    e.block.add("dns.google");
    assert!(e.blocked_doh("dns.google", NOW));
    assert!(e.match_doh("x.dns.google", NOW));
    e.white.add("dns.google");
    assert!(!e.blocked_doh("dns.google", NOW)); // cloud allow rescues DoH
    assert!(e.match_doh("dns.google", NOW)); // raw match ignores white
    let mut e = engine();
    e.user_block.add("dns.google");
    assert!(e.blocked_doh("dns.google", NOW)); // user block defers to DoH table
    e.safety_white.add("dns.google");
    assert!(!e.blocked_doh("dns.google", NOW));
    // cloud block alone never makes doh_blocked
    let mut e = engine();
    e.doh_hosts = DomainSet::new();
    assert!(!e.blocked_doh("ads.example.com", NOW));
    // decide_dns triple
    let e = engine();
    assert_eq!(e.decide_dns("dns.google", true, true, NOW), (true, true, true));
    assert_eq!(e.decide_dns("dns.google", false, false, NOW), (false, false, false));
    assert_eq!(e.decide_dns("ads.example.com", true, true, NOW), (true, false, false));
}

#[test]
fn wildcard_match_and_guard() {
    assert!(match_wildcard("*.example.com", "example.com")); // bare
    assert!(match_wildcard("*.example.com", "a.b.example.com"));
    assert!(match_wildcard("*snssdk*", "api.snssdk.com"));
    assert!(match_wildcard("ads*.example.com", "ads1.example.com"));
    assert!(!match_wildcard("ads*.example.com", "xads1.example.com"));
    assert!(!match_wildcard("*.example.com", "badexample.com"));

    let mut w = WildcardSet::new();
    w.add("*com*");
    w.add("*.com");
    w.add("*a*");
    w.add("*ad*qm*");
    assert_eq!(w.len(), 0); // poison rejected
    w.add("*snssdk*");
    w.add("*-plat.wsukwai.com");
    w.add("ads*.example.com");
    assert_eq!(w.len(), 3);
    assert!(w.matches("x.snssdk.com"));
    assert!(w.matches("a-plat.wsukwai.com"));
    assert!(!w.matches("wsukwai.com"));
    assert!(w.matches("ads9.example.com"));

    assert!(wildcard_equivalent_protected("*.qq.com"));
    assert!(wildcard_equivalent_protected("*snssdk*"));
    assert!(!wildcard_equivalent_protected("ads*.gifshow.com"));
}

#[test]
fn list_parsing_guards() {
    let cloud_block = parse_list_text(
        "ads.example.com\n!imp.example.com\n||rule.example.com^\n0.0.0.0 hosts.example.com # note\ngifshow.com\ncloudfront.net\n! comment line\n# hash\nbad line here\n",
        ListOptions { drop_protected_bare: true, drop_shared_bare: true, collect_wild: false },
    );
    assert!(cloud_block.set.matches("ads.example.com"));
    assert!(cloud_block.set.matches("rule.example.com"));
    assert!(cloud_block.set.matches("hosts.example.com"));
    assert!(!cloud_block.set.matches("gifshow.com")); // protected bare dropped
    assert!(!cloud_block.set.matches("cloudfront.net")); // shared bare dropped
    assert!(cloud_block.important.matches("imp.example.com"));
    assert!(!cloud_block.set.matches("imp.example.com"));

    // user list unfiltered: explicit protected block respected
    let user = parse_list_text("gifshow.com\n", ListOptions::default());
    assert!(user.set.matches("gifshow.com"));

    // safety wild lines
    let safety = parse_list_text(
        "alipay.com\n*-plat.wsukwai.com\n",
        ListOptions { collect_wild: true, ..Default::default() },
    );
    assert!(safety.set.matches("alipay.com"));
    assert!(safety.wild.matches("a-plat.wsukwai.com"));

    let (ws, imp) = parse_wildcard_text("*.qq.com\nads*.example.com\n!*imp.example.net*\n", true);
    assert_eq!(ws.len(), 1); // *.qq.com guarded out
    assert_eq!(imp.len(), 1);
    assert!(cloud_list_collapsed("blocklist.txt", 1000, 100));
    assert!(!cloud_list_collapsed("user_blocklist.txt", 1000, 0));
    assert!(!cloud_list_collapsed("blocklist.txt", 50, 0));
}

#[test]
fn app_rules() {
    let entries = parse_app_rule_entries(
        "com.a\t10123\tallow\ncom.b\t10123\tblock\ncom.c\t9999\tblock\nbad line\ncom.d\t10200\tallow\ncom.d\t10200\tallow\n",
    );
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].mode, AppRuleMode::Block); // conflict block wins
    assert_eq!(entries[0].pkgs.len(), 2);
    let rules = AppRules::from_entries(&entries);
    assert_eq!(rules.rule_for(0), AppRuleMode::None);
    assert_eq!(rules.mode_for(Some(10200), Some(APP_BLOCK_MARK)), AppRuleMode::Allow); // uid wins
    assert_eq!(rules.mode_for(Some(10300), Some(APP_BLOCK_MARK)), AppRuleMode::None); // stale mark ignored
    assert_eq!(rules.mode_for(None, Some(APP_ALLOW_MARK)), AppRuleMode::Allow);
    assert_eq!(rules.mode_for(Some(0), Some(APP_ALLOW_MARK | APP_BLOCK_MARK)), AppRuleMode::Block);

    let mut sync = AppAllowSync::new();
    sync.add_name("p5.d.meituan.net");
    assert!(sync.covers("p5.d.meituan.net"));
    assert!(sync.covers("other.d.meituan.net")); // parent synced
    assert!(!sync.covers("meituan.net")); // 2-label never parent
    assert!(!sync.covers("x.meituan.net"));
    assert!(valid_learn_domain("api.example.com"));
    assert!(!valid_learn_domain("192.168.1.1"));
    assert!(!valid_learn_domain("host.local"));
    assert!(app_allow_bad_domain("ads.example.com"));
    assert!(app_allow_business_domain("api.example.com"));
}

#[test]
fn candidates_and_ech_outer() {
    let e = engine();
    let sw = Switches { sni_filter: true, doh_filter: true, dot_filter: true };
    let sync = AppAllowSync::new();
    let v = e.judge_candidates(["good.example.org", "ads.example.com"], 443, sw, false, &sync, NOW);
    assert!(v.blocked && !v.doh_only);
    assert_eq!(v.blocked_name, Some("ads.example.com"));
    let v = e.judge_candidates(["dns.google"], 443, sw, false, &sync, NOW);
    assert!(v.blocked && v.doh_only);
    // 853 only DoH table
    assert!(!e.candidate_judge("ads.example.com", 853, sw, false, false, NOW).blocked);
    assert!(e.candidate_judge("dns.google", 784, sw, false, false, NOW).blocked);
    // app-allow rescue only when ALL blocked candidates synced
    let mut sync = AppAllowSync::new();
    sync.add_name("ads.example.com");
    let v = e.judge_candidates(["ads.example.com", "tracker.net"], 443, sw, false, &sync, NOW);
    assert!(v.blocked);
    let v = e.judge_candidates(["ads.example.com"], 443, sw, false, &sync, NOW);
    assert!(!v.blocked);
    // ECH outer: public name never blocked, synced rescued
    let mut e2 = engine();
    e2.block.add("cloudflare-ech.com");
    assert!(!e2.ech_outer_blocked("cloudflare-ech.com", 443, sw, &AppAllowSync::new(), NOW));
    assert!(e.ech_outer_blocked("ads.example.com", 443, sw, &AppAllowSync::new(), NOW));
    assert!(!e.ech_outer_blocked("ads.example.com", 443, sw, &sync, NOW));
}

#[test]
fn dns_chain() {
    let e = engine();
    let sync = AppAllowSync::new();
    let targets = [ChainTarget { name: "cdn.ads.example.com", kind: ChainKind::Cname }];
    let v = e.judge_dns_response(&["video.example.org"], &[1], &targets, &sync, NOW);
    assert!(v.blocked && v.judged_cname && !v.judged_svcb);
    assert_eq!(v.target, Some("cdn.ads.example.com"));
    // explicit-allow qname rescues whole response
    let v = e.judge_dns_response(&["good.ads.example.com"], &[65], &targets, &sync, NOW);
    assert!(!v.blocked && v.judged_svcb && v.q_explicit);
    // synced target skipped
    let mut sync = AppAllowSync::new();
    sync.add_name("cdn.ads.example.com");
    let v = e.judge_dns_response(&["video.example.org"], &[1], &targets, &sync, NOW);
    assert!(!v.blocked);
    // no targets fast path
    let v = e.judge_dns_response(&["ads.example.com"], &[1], &[], &sync, NOW);
    assert!(!v.blocked && !v.q_judged);
}

#[test]
fn ip_verdict_and_ech_fallback() {
    let e = engine();
    let sw = Switches { sni_filter: true, doh_filter: false, dot_filter: false };
    let sync = AppAllowSync::new();
    let ip: IpAddr = "203.0.114.7".parse().unwrap();
    let mut c = IpVerdictCache::new();
    assert!(c.learn(ip, "ads.example.com", true, false, NOW));
    // r166: 同条目重复学习 noop
    assert!(c.learn_noop(ip, "ads.example.com", true, false, NOW));
    assert!(!c.learn(ip, "ads.example.com", true, false, NOW));
    assert!(!c.learn_noop(ip, "other.example.com", true, false, NOW));
    assert_eq!(c.lookup(ip, NOW), Some("ads.example.com"));
    assert_eq!(e.ech_fallback_blocked(&c, ip, 443, sw, &sync, NOW), Some("ads.example.com"));
    assert_eq!(e.ech_fallback_blocked(&c, ip, 80, sw, &sync, NOW), None); // plain HTTP no
    assert_eq!(e.ech_fallback_blocked(&c, ip, 443, sw, &sync, NOW + 1801), None); // expired
    // allow veto wins
    c.learn(ip, "good.example.org", false, true, NOW);
    assert_eq!(c.lookup(ip, NOW), None);
    // shared CDN: 3 ordinary suffixes -> veto
    let ip2: IpAddr = "203.0.114.8".parse().unwrap();
    let mut c2 = IpVerdictCache::new();
    c2.learn(ip2, "ads.example.com", true, false, NOW);
    for d in ["a.one.org", "b.two.org", "c.three.org"] {
        c2.learn(ip2, d, false, false, NOW);
    }
    assert_eq!(c2.lookup(ip2, NOW), None);
    // private IP never learned
    let priv_ip: IpAddr = "192.168.1.5".parse().unwrap();
    c2.learn(priv_ip, "ads.example.com", true, false, NOW);
    assert_eq!(c2.lookup(priv_ip, NOW), None);
    // current whitelist rescues stale IP association
    let mut e2 = engine();
    e2.white.add("ads.example.com");
    let mut c3 = IpVerdictCache::new();
    c3.learn(ip, "ads.example.com", true, false, NOW);
    assert_eq!(e2.ech_fallback_blocked(&c3, ip, 443, sw, &sync, NOW), None);
}

#[test]
fn doh_cidr() {
    assert!(valid_doh_cidr("8.8.8.0/24", false));
    assert!(!valid_doh_cidr("8.8.0.0/16", false));
    assert!(!valid_doh_cidr("127.0.0.1/32", false));
    assert!(!valid_doh_cidr("0.0.0.0/0", false));
    assert!(valid_doh_cidr("192.168.1.0/24", false)); // LAN allowed
    assert!(valid_doh_cidr("2001:4860:4860::/64", true));
    assert!(!valid_doh_cidr("2001:4860::/32", true));
    assert!(!valid_doh_cidr("::1/128", true));
    assert!(!valid_doh_cidr("fe80::1/128", true));
    assert!(!valid_doh_cidr("8.8.8.0/24", true));
}

#[test]
fn temp_allow_parse() {
    let m = parse_temp_allow(&format!("a.example.com {}\nb.example.com {}\nbad\n", NOW + 60, NOW - 1), NOW);
    assert_eq!(m.len(), 1);
    assert!(m.contains_key("a.example.com"));
    // 补漏: 单标签/非法域名拒收 (com 入表后缀放行整棵 TLD)。
    let m = parse_temp_allow(
        &format!(
            "com {}\nlocalhost {}\n-bad.example.com {}\nunder_score.example.com {}\nok.example.com {}\n",
            NOW + 60, NOW + 60, NOW + 60, NOW + 60, NOW + 60
        ),
        NOW,
    );
    assert_eq!(m.len(), 1);
    assert!(m.contains_key("ok.example.com"));
}

#[test]
fn adguard_exception_domain_modifier_dropped() {
    // 补漏: @@ 例外行带 domain= 是作用域放行, 入表变全局
    // 放行故整行丢; 无 domain= 例外与 block 行不变。
    let w = parse_list_text(
        "@@||scoped.example.com^$domain=site.example.com\n@@||plain.example.com^$third-party\n||block.example.com^$domain=site.example.com\n",
        ListOptions::default(),
    );
    assert!(!w.set.matches("scoped.example.com"));
    assert!(w.set.matches("plain.example.com"));
    assert!(w.set.matches("block.example.com"));
    assert!(adguard_exception_scoped("@@||a.example.com^$important,domain=x.example.com"));
    assert!(!adguard_exception_scoped("@@||a.example.com^$third-party"));
    assert!(!adguard_exception_scoped("||a.example.com^$domain=x.example.com"));
}

#[test]
fn ech_public_subdomain_and_unicode_r191() {
    let sw = Switches { sni_filter: true, doh_filter: true, dot_filter: true };
    let sync = AppAllowSync::new();
    let mut e = engine();
    e.block.add("cloudflare-ech.com");
    // 公开名子域豁免 (大小写/尾点不敏感), 后缀冒充不豁免
    assert!(is_ech_public_name("cloudflare-ech.com"));
    assert!(is_ech_public_name("x.y.cloudflare-ech.com"));
    assert!(is_ech_public_name("X.Cloudflare-ECH.com."));
    assert!(!is_ech_public_name("cloudflare-ech.com.evil.com"));
    assert!(!is_ech_public_name("notcloudflare-ech.com"));
    assert!(!is_ech_public_name("ééééééééé.example")); // 非 ASCII 不 panic
    assert!(!e.ech_outer_blocked("x.cloudflare-ech.com", 443, sw, &sync, NOW));
    e.block.add("evil.com");
    assert!(e.ech_outer_blocked("cloudflare-ech.com.evil.com", 443, sw, &sync, NOW));
    // DNS 响应 Ech 目标子域豁免, 普通 CNAME 子域照拦
    let targets = [ChainTarget { name: "x.cloudflare-ech.com", kind: ChainKind::Ech }];
    let v = e.judge_dns_response(&["video.example.org"], &[65], &targets, &sync, NOW);
    assert!(!v.blocked);
    let targets = [ChainTarget { name: "x.cloudflare-ech.com", kind: ChainKind::Cname }];
    let v = e.judge_dns_response(&["video.example.org"], &[1], &targets, &sync, NOW);
    assert!(v.blocked);
    // 非 ASCII 名转 punycode 命中名单
    let mut e2 = Engine::new();
    e2.block.add("xn--bcher-kva.example");
    e2.block.add("xn--4rr70v.example");
    assert!(e2.blocked("bücher.example", NOW));
    assert!(e2.blocked("x.广告.example", NOW));
    assert!(!e2.blocked("good.example", NOW));
}
