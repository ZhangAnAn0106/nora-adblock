// nora-ipblock: IP-layer blocklist builder (Rust port of the Go
// builder in nora-adblock-daemon-fix54/ipblock, zero dependencies).
//
// Reads config + five domain lists from the data dir, resolves
// block domains to IPs, subtracts allow-side IPs and bogus
// addresses, writes ipblock.list for the script to load into sets;
// results cached in ipcache.tsv, status in ipblock.state.
//
// CLI / inputs / outputs / state fields are byte-compatible with
// the Go builder, including: negative-cache markers (0.0.0.0/::)
// never enter the list, bogus IPs are dropped by the builder and
// not counted as vetoed, all writes are atomic (temp + rename),
// and the shrink/fail guards keep the old list (cache still
// written so coverage climbs round over round).

mod config;
mod dns;
mod store;
mod timezone;

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use config::{load_config, Config};
use dns::{
    check_upstream, current_egress_mark, error_stats, exchange, is_shared_cdn_name,
    query_domain, reset_error_stats, rotate_egress_mark, set_tcp_only, DomainResult,
    ExchangeFn, QueryStatus,
};
use store::{
    build_list, format_ip, load_cache, load_domains, merge_retained_ips, parse_addr_go,
    parse_list_ips, render_cache, render_list, sorted_keys, write_file_atomic, BuiltList,
    Cache, CacheEntry, DomainSets, State,
};

const VERSION: &str = "0.1.0-beta23-r16"; // same as Go builder; scripts don't parse it

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exch: Arc<ExchangeFn> = Arc::new(exchange);
    std::process::exit(run(&args, &mut std::io::stdout(), &mut std::io::stderr(), &exch));
}

// ---------- CLI (Go flag package semantics) ----------

#[derive(Default)]
struct Cli {
    data: String,
    check: bool,
    flush: bool,
    refresh: bool,
    restore: bool,
    status: bool,
    version: bool,
    gather: String,
    max: i64,
}

fn usage_text() -> String {
    // Go flag.PrintDefaults output, alphabetical, verbatim.
    "Usage: nora-ipblock -data <dir> (-refresh|-restore|-flush|-status|-check|-version)\n\
     \x20\x20-check\n\
     \x20\x20\x20\x20\t实测各上游可达性（查 example.com）\n\
     \x20\x20-data string\n\
     \x20\x20\x20\x20\tdata 目录（含 config 与各名单） (default \".\")\n\
     \x20\x20-flush\n\
     \x20\x20\x20\x20\t清空缓存与 IP 清单\n\
     \x20\x20-refresh\n\
     \x20\x20\x20\x20\t解析名单域名，写缓存与 IP 清单\n\
     \x20\x20-restore\n\
     \x20\x20\x20\x20\t只用缓存恢复 IP 清单（不查询）\n\
     \x20\x20-status\n\
     \x20\x20\x20\x20\t打印上次刷新状态\n\
     \x20\x20-version\n\
     \x20\x20\x20\x20\t打印版本\n"
        .to_string()
}

enum ParseResult {
    Ok(Cli),
    Help,
    Error(String),
}

fn parse_bool(s: &str) -> Option<bool> {
    // strconv.ParseBool
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

fn parse_cli(args: &[String]) -> ParseResult {
    let mut cli = Cli { data: ".".to_string(), ..Default::default() };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        if arg.len() < 2 || !arg.starts_with('-') {
            break; // first positional stops flag parsing (Go flag)
        }
        let mut name = &arg[1..];
        if let Some(rest) = name.strip_prefix('-') {
            name = rest;
            if name.is_empty() {
                break; // "--" terminator
            }
        }
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return ParseResult::Error(format!("bad flag syntax: {}", arg));
        }
        let (name, inline_val) = match name.find('=') {
            Some(eq) => (&name[..eq], Some(name[eq + 1..].to_string())),
            None => (name, None),
        };
        let bool_slot = match name {
            "check" => Some(&mut cli.check),
            "flush" => Some(&mut cli.flush),
            "refresh" => Some(&mut cli.refresh),
            "restore" => Some(&mut cli.restore),
            "status" => Some(&mut cli.status),
            "version" => Some(&mut cli.version),
            _ => None,
        };
        if let Some(slot) = bool_slot {
            match inline_val {
                None => *slot = true,
                Some(v) => match parse_bool(&v) {
                    Some(b) => *slot = b,
                    None => {
                        return ParseResult::Error(format!(
                            "invalid value {} for flag -{}: parse error",
                            dns::go_quote(&v),
                            name
                        ))
                    }
                },
            }
            continue;
        }
        if name == "gather" || name == "max" {
            let v = match inline_val {
                Some(v) => v,
                None => {
                    if i >= args.len() {
                        return ParseResult::Error(format!("flag needs an argument: -{}", name));
                    }
                    let v = args[i].clone();
                    i += 1;
                    v
                }
            };
            if name == "gather" { cli.gather = v; } else { cli.max = v.parse().unwrap_or(0); }
            continue;
        }
        if name == "data" {
            match inline_val {
                Some(v) => cli.data = v,
                None => {
                    if i >= args.len() {
                        return ParseResult::Error("flag needs an argument: -data".into());
                    }
                    cli.data = args[i].clone();
                    i += 1;
                }
            }
            continue;
        }
        if name == "help" || name == "h" {
            return ParseResult::Help;
        }
        return ParseResult::Error(format!("flag provided but not defined: -{}", name));
    }
    ParseResult::Ok(cli)
}

fn run_gather(data_dir: &PathBuf, fam: &str, max: i64, stdout: &mut dyn Write) -> i32 {
    let fam6 = match fam { "6" => true, "4" => false, _ => return 2 };
    let max = if max <= 0 { 8192usize } else { max as usize };
    let text = std::fs::read_to_string(data_dir.join("run/ipblock.list")).unwrap_or_default();
    for c in store::gather_cidrs(&text, fam6, max) {
        let _ = writeln!(stdout, "{}", c);
    }
    0
}

fn run(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    exch: &Arc<ExchangeFn>,
) -> i32 {
    let cli = match parse_cli(args) {
        ParseResult::Ok(c) => c,
        ParseResult::Help => {
            let _ = write!(stderr, "{}", usage_text());
            return 0;
        }
        ParseResult::Error(msg) => {
            let _ = writeln!(stderr, "{}", msg);
            let _ = write!(stderr, "{}", usage_text());
            return 2;
        }
    };
    let data_dir = PathBuf::from(&cli.data);
    // Mode priority: version > status > flush > restore > refresh > check.
    if cli.version {
        let _ = writeln!(stdout, "nora-ipblock {}", VERSION);
        0
    } else if cli.status {
        run_status(&data_dir, stdout)
    } else if cli.flush {
        run_flush(&data_dir, stdout)
    } else if cli.restore {
        run_build(&data_dir, "restore", stdout, exch)
    } else if cli.refresh {
        run_build(&data_dir, "refresh", stdout, exch)
    } else if !cli.gather.is_empty() {
        run_gather(&data_dir, &cli.gather, cli.max, stdout)
    } else if cli.check {
        run_check(&data_dir, stdout, exch)
    } else {
        let _ = write!(stderr, "{}", usage_text());
        2
    }
}

fn run_status(data_dir: &Path, stdout: &mut dyn Write) -> i32 {
    match std::fs::read(data_dir.join("run/ipblock.state")) {
        Err(_) => {
            let _ = writeln!(stdout, "ok=0 error=no_state");
            0
        }
        Ok(raw) => {
            let _ = stdout.write_all(&raw);
            if raw.last() != Some(&b'\n') {
                let _ = writeln!(stdout);
            }
            0
        }
    }
}

fn run_flush(data_dir: &Path, stdout: &mut dyn Write) -> i32 {
    match std::fs::remove_file(data_dir.join("ipcache.tsv")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            let _ = writeln!(stdout, "ok=0 error=flush_cache_failed");
            return 1;
        }
    }
    if write_file_atomic(data_dir, "ipblock.list", &render_list(&BuiltList::default())).is_err() {
        let _ = writeln!(stdout, "ok=0 error=write_list_failed");
        return 1;
    }
    let _ = writeln!(stdout, "ok=1 flushed=1");
    0
}

fn run_check(data_dir: &Path, stdout: &mut dyn Write, exch: &Arc<ExchangeFn>) -> i32 {
    let cfg = load_config(data_dir);
    let mut all_ok = true;
    for up in &cfg.upstreams {
        let start = Instant::now();
        let result = check_upstream(up, exch);
        let mut ms = start.elapsed().as_millis() as i64;
        if ms < 1 {
            ms = 1;
        }
        match result {
            Err(e) => {
                all_ok = false;
                let _ = writeln!(stdout, "upstream={} ok=0 ms={} error={}", up, ms, e);
            }
            Ok(ips) => {
                let parts: Vec<String> = ips.iter().map(|ip| format_ip(*ip)).collect();
                let _ = writeln!(
                    stdout,
                    "upstream={} ok=1 ms={} ips={}",
                    up,
                    ms,
                    parts.join(",")
                );
            }
        }
    }
    if all_ok { 0 } else { 1 }
}

// ---------- build (refresh / restore) ----------

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn run_build(
    data_dir: &Path,
    kind: &str,
    stdout: &mut dyn Write,
    exch: &Arc<ExchangeFn>,
) -> i32 {
    // restore/refresh 共用构建锁：并发写 list/cache/state 三文件
    // 会互相覆写（r152 restore 撞 refresh，state 被刷成 queried=0）。
    // restore 撞锁直接延后（refresh 本就会按新名单重建），refresh 等。
    let lock_dir = data_dir.join("run/.ipbuild.lock");
    if data_dir.is_dir() { let _ = std::fs::create_dir_all(data_dir.join("run")); }
    let mut waited = 0;
    loop {
        match std::fs::create_dir(&lock_dir) {
            Ok(()) => {
                let _ = std::fs::write(lock_dir.join("owner"), format!("{} {}", std::process::id(), kind));
                break;
            }
            Err(_) => {
                let owner = std::fs::read_to_string(lock_dir.join("owner")).unwrap_or_default();
                let pid: i32 = owner.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
                let alive = pid > 0 && Path::new(&format!("/proc/{pid}")).exists();
                if !alive {
                    if std::fs::remove_dir_all(&lock_dir).is_err() && !lock_dir.exists() {
                        break; // data 目录不存在等：无锁继续，走原写失败路径
                    }
                    continue;
                }
                if kind != "refresh" {
                    let _ = writeln!(stdout, "ok=1 kind={kind} ips4=0 ips6=0 vetoed=0 queried=0 fail=0 note=deferred_build_active");
                    return 0;
                }
                if waited >= 300 {
                    let _ = writeln!(stdout, "ok=0 error=build_lock_timeout owner={owner}");
                    return 1;
                }
                waited += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    struct LockGuard(PathBuf);
    impl Drop for LockGuard {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _lock = LockGuard(lock_dir);
    let start = Instant::now();
    let start_epoch = now_epoch();
    let cfg = load_config(data_dir);
    let ds = load_domains(data_dir);
    let mut c = load_cache(data_dir, start_epoch);

    let mut st = State {
        last_run: timezone::format_last_run(start_epoch),
        last_epoch: start_epoch,
        kind: kind.to_string(),
        ok: 1,
        note: "ok".to_string(),
        upstream: cfg.upstreams.join(","),
        interval_h: cfg.interval_h,
        ttl_min: cfg.ttl_min,
        ttl_max: cfg.ttl_max,
        domains_block: ds.block.len() as i64,
        domains_allow: (ds.allow.len() + ds.allow_wild.len()) as i64,
        skipped_wildcard: ds.skipped_wildcard,
        files_missing: ds.files_missing.join(","),
        cache_pruned: c.pruned,
        budget_s: cfg.budget_s,
        ..Default::default()
    };

    // r169: 先继承旧 state 的 last_refresh_*; refresh 完成后
    // 用本轮覆盖, restore/其他 kind 保留旧值不覆盖——refresh
    // 全败证据不被同秒 restore 的 queried=0 note=ok 刷掉。
    if let Ok(old_text) = std::fs::read_to_string(data_dir.join("run/ipblock.state")) {
        st.inherit_last_refresh(&State::parse_last_refresh(&old_text));
    }

    // r49: IP-literal list entries seed straight into the cache
    // (also on restore: not a query).
    seed_literal_entries(&cfg, &ds, &mut c, start_epoch);

    if kind == "refresh" {
        refresh_query(data_dir, &cfg, &ds, &mut c, start, start_epoch, &mut st, exch);
        // shrink guard 可能把 note 改成 kept_old_*; last_refresh
        // 在此先记刷新定性 (如 dns_egress_dead_abort)。
        st.record_refresh(start_epoch);
    } else if !c.exists || c.entries.is_empty() {
        st.note = "no_cache".to_string();
    } else if ds.block.len() + ds.allow.len() == 0 {
        st.note = "no_domains".to_string();
    }

    // fix54r37: stale entries only for domains still in the lists.
    let loaded_at = c.loaded_at;
    c.entries.retain(|e| {
        if loaded_at > 0 && e.expire <= loaded_at {
            (e.kind == b'b' && ds.block.contains(&e.domain))
                || (e.kind == b'a' && ds.allow.contains(&e.domain))
        } else {
            true
        }
    });

    let mut bl = build_list(&c.entries, &ds);
    st.ips4 = bl.ips4.len() as i64;
    st.ips6 = bl.ips6.len() as i64;
    st.ips_vetoed = bl.vetoed;
    let (total, blocked, allowed) = c.counts();
    st.cache_total = total;
    st.cache_blocked = blocked;
    st.cache_allowed = allowed;
    st.stale_kept = c.entries.iter().filter(|e| c.is_stale_entry(e)).count() as i64;
    st.elapsed_ms = start.elapsed().as_millis() as i64;
    // r171 诊断字段: 出口 mark + exchange 错误分类。
    st.egress_mark = format!("0x{:08x}", current_egress_mark());
    let (sf, rf, to, ot) = error_stats();
    st.dns_err_counts = format!("servfail={sf},refused={rf},timeout={to},other={ot}");

    // fix54r16 shrink guard + r37 progressive + r61 timeout +
    // r171 合并保留: 旧版 guard 只"不写新清单", 但清单仍可
    // 逐轮 70% 棘轮塌陷, 且 12h 到期一放行就塌到当轮小清单
    // (诊断 1600: 万级 -> 1009)。r171: 刷新不健康 (熔断
    // note 或真失败率 >30%) 时新旧清单并集写回, 不设过期
    // 放行; 健康 shrink/restore 仍走 70% guard + 12h 放行,
    // 但 guard 触发时也写并集 (新 IP 不丢、旧 IP 不塌)。
    let (old4, old6) = count_existing_list(data_dir);
    let old_total = old4 + old6;
    let new_total = st.ips4 + st.ips6;
    let abort_note = matches!(
        st.note.as_str(),
        "dns_egress_dead_abort" | "dns_block_hijack_abort" | "dns_mass_fail_abort"
    );
    let unhealthy_refresh = kind == "refresh"
        && (abort_note || (st.queried >= 20 && st.query_fail * 10 > st.queried * 3));
    if old_total > 0 && new_total < old_total && unhealthy_refresh {
        let old_ips = parse_list_ips(
            &std::fs::read_to_string(data_dir.join("run/ipblock.list")).unwrap_or_default(),
        );
        st.retained_old_ips = merge_retained_ips(&mut bl, &old_ips, &c.entries, &ds);
        st.ips4 = bl.ips4.len() as i64;
        st.ips6 = bl.ips6.len() as i64;
        if !abort_note {
            st.note = "kept_old_refresh_fail".to_string();
        }
        clear_shrink_mark(data_dir);
        st.elapsed_ms = start.elapsed().as_millis() as i64;
        if write_file_atomic(data_dir, "ipblock.list", &render_list(&bl)).is_err() {
            let _ = writeln!(stdout, "ok=0 error=write_list_failed");
            return 1;
        }
        if write_file_atomic(data_dir, "ipcache.tsv", &render_cache(&c.entries)).is_err() {
            let _ = writeln!(stdout, "ok=0 error=write_cache_failed");
            return 1;
        }
        if write_file_atomic(data_dir, "ipblock.state", &st.render()).is_err() {
            let _ = writeln!(stdout, "ok=0 error=write_state_failed");
            return 1;
        }
        let _ = writeln!(
            stdout,
            "ok=1 kind={} ips4={} ips6={} vetoed={} queried={} fail={} note={}",
            kind, st.ips4, st.ips6, st.ips_vetoed, st.queried, st.fail_domains, st.note
        );
        return 0;
    }
    if old_total >= 100 {
        let fail_guard = kind == "refresh"
            && st.queried >= 20
            && st.fail_domains * 2 > st.queried
            && new_total < old_total;
        let mut shrink_guard = new_total * 10 < old_total * 7;
        if shrink_guard && !fail_guard && shrink_guard_expired(data_dir, start_epoch) {
            shrink_guard = false;
            st.note = "shrink_accepted_after_timeout".to_string();
        }
        if fail_guard || shrink_guard {
            st.note = if fail_guard {
                "kept_old_refresh_fail".to_string()
            } else {
                "kept_old_shrink".to_string()
            };
            // r171: 写并集而非原样保留旧清单。
            let old_ips = parse_list_ips(
                &std::fs::read_to_string(data_dir.join("run/ipblock.list")).unwrap_or_default(),
            );
            st.retained_old_ips = merge_retained_ips(&mut bl, &old_ips, &c.entries, &ds);
            st.ips4 = bl.ips4.len() as i64;
            st.ips6 = bl.ips6.len() as i64;
            st.elapsed_ms = start.elapsed().as_millis() as i64;
            if write_file_atomic(data_dir, "ipblock.list", &render_list(&bl)).is_err() {
                let _ = writeln!(stdout, "ok=0 error=write_list_failed");
                return 1;
            }
            if write_file_atomic(data_dir, "ipcache.tsv", &render_cache(&c.entries)).is_err() {
                let _ = writeln!(stdout, "ok=0 error=write_cache_failed");
                return 1;
            }
            if write_file_atomic(data_dir, "ipblock.state", &st.render()).is_err() {
                let _ = writeln!(stdout, "ok=0 error=write_state_failed");
                return 1;
            }
            let _ = writeln!(
                stdout,
                "ok=1 kind={} ips4={} ips6={} vetoed={} queried={} fail={} note={}",
                kind, st.ips4, st.ips6, st.ips_vetoed, st.queried, st.fail_domains, st.note
            );
            return 0;
        }
    }

    clear_shrink_mark(data_dir);
    // Write order list -> cache -> state (state last: the panel
    // judges completion by last_run changing).
    if write_file_atomic(data_dir, "ipblock.list", &render_list(&bl)).is_err() {
        let _ = writeln!(stdout, "ok=0 error=write_list_failed");
        return 1;
    }
    if write_file_atomic(data_dir, "ipcache.tsv", &render_cache(&c.entries)).is_err() {
        let _ = writeln!(stdout, "ok=0 error=write_cache_failed");
        return 1;
    }
    if write_file_atomic(data_dir, "ipblock.state", &st.render()).is_err() {
        let _ = writeln!(stdout, "ok=0 error=write_state_failed");
        return 1;
    }
    let _ = writeln!(
        stdout,
        "ok=1 kind={} ips4={} ips6={} vetoed={} queried={} fail={} note={}",
        kind, st.ips4, st.ips6, st.ips_vetoed, st.queried, st.fail_domains, st.note
    );
    0
}

#[derive(Clone)]
struct QueryTask {
    kind: u8,
    domain: String,
}

struct TaskOutcome {
    task: QueryTask,
    result: Option<DomainResult>, // None = skipped (budget)
}

fn refresh_query(
    data_dir: &Path,
    cfg: &Config,
    ds: &DomainSets,
    c: &mut Cache,
    start: Instant,
    start_epoch: i64,
    st: &mut State,
    exch: &Arc<ExchangeFn>,
) {
    if ds.block.len() + ds.allow.len() == 0 {
        st.note = "no_domains".to_string();
        return;
    }
    let hits = c.hit_set();
    let tiers = stale_tiers(c);

    // r37 interleave 3 block : 1 allow; r49 rotate+spread;
    // r50 coverage tiers (absent, stale-positive, stale-negative).
    let mut allow_tasks: Vec<QueryTask> = Vec::new();
    for d in order_by_tier(sorted_keys(&ds.allow), b'a', &hits, &tiers, start_epoch) {
        if hits.contains(&(b'a', d.clone())) {
            continue;
        }
        if parse_addr_go(&d).is_some() {
            continue; // literal, seeded
        }
        if allow_tasks.len() as i64 >= cfg.allow_max {
            break;
        }
        allow_tasks.push(QueryTask { kind: b'a', domain: d });
    }
    let mut block_tasks: Vec<QueryTask> = Vec::new();
    for d in order_by_tier(sorted_keys(&ds.block), b'b', &hits, &tiers, start_epoch) {
        if hits.contains(&(b'b', d.clone())) {
            continue;
        }
        if parse_addr_go(&d).is_some() {
            continue;
        }
        // r49: shared-CDN-suffix block domains can never enter the
        // table; skip the query (allow side keeps veto value).
        if is_shared_cdn_name(&d) {
            st.skipped_shared += 1;
            continue;
        }
        block_tasks.push(QueryTask { kind: b'b', domain: d });
    }
    // r164: 今日实际拦到的热域名优先查。预算内查不完 15 万，
    // 按字母/轮转查到的多是没人访问的，IP 层形同虚设；
    // blocked_stats 计数降序（稳定排序保留 tier 顺序）。
    if let Ok(text) = std::fs::read_to_string(data_dir.join("run/blocked_stats")) {
        let mut hot: HashMap<String, i64> = HashMap::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 {
                if let Ok(n) = f[1].parse::<i64>() {
                    if n > 0 {
                        hot.insert(f[0].to_string(), n);
                    }
                }
            }
        }
        if !hot.is_empty() {
            block_tasks.sort_by_key(|t| std::cmp::Reverse(hot.get(&t.domain).copied().unwrap_or(0)));
        }
    }
    let tasks = interleave_tasks(allow_tasks, block_tasks);
    if tasks.is_empty() {
        return;
    }

    // r171: 换通道重试轮。诊断 1600: 首轮 309 全败 1 秒熔断
    // 后直接结束, 等 2h 下一周期; 且探针活/批量死说明通道
    // (mark/上游/UDP 面/并发) 有一面是坏的, 不换通道重试
    // 下一周期大概率同死。大面积失败时短间隔后换通道重试
    // 失败+跳过任务: 轮2 = 换 mark + TCP53 + 并发/4;
    // 轮3 = 再换 mark + 回 UDP + 扩上游 + 并发再/4。
    // budget 下限 120s (config 60 时也给重试留窗口)。
    let budget_s = cfg.budget_s.max(120) as u64;
    let hard_deadline = start + Duration::from_secs(budget_s + 180);
    let mut deadline = start + Duration::from_secs(budget_s);
    reset_error_stats();
    set_tcp_only(false);
    let index: HashMap<(u8, String), usize> = tasks
        .iter()
        .enumerate()
        .map(|(i, t)| ((t.kind, t.domain.clone()), i))
        .collect();
    let mut results: Vec<Option<DomainResult>> = (0..tasks.len()).map(|_| None).collect();
    let mut pending: Vec<usize> = (0..tasks.len()).collect();
    let mut concurrency = cfg.concurrency;
    let mut upstreams = cfg.upstreams.clone();
    let mut abort_note: Option<&'static str>;
    let mut mass_fail;
    let mut round = 0i64;
    loop {
        round += 1;
        st.refresh_rounds = round;
        let round_tasks: Vec<QueryTask> = pending.iter().map(|&i| tasks[i].clone()).collect();
        let (outcomes, note) =
            run_tasks_channel(concurrency, &upstreams, round_tasks, deadline, exch);
        abort_note = note;
        for o in outcomes {
            if let Some(r) = o.result {
                if let Some(&i) = index.get(&(o.task.kind, o.task.domain.clone())) {
                    results[i] = Some(r);
                }
            }
        }
        let attempted = results.iter().filter(|r| r.is_some()).count();
        let conclusive = results
            .iter()
            .flatten()
            .filter(|r| r.status != QueryStatus::Fail)
            .count();
        let failed = attempted - conclusive;
        mass_fail = abort_note.is_some()
            || (attempted >= 64 && conclusive == 0)
            || (attempted >= 64 && failed * 10 > attempted * 8);
        if !mass_fail || round > cfg.retry_rounds {
            break;
        }
        pending = results
            .iter()
            .enumerate()
            .filter(|(_, r)| match r {
                None => true,
                Some(r) => r.status == QueryStatus::Fail,
            })
            .map(|(i, _)| i)
            .collect();
        if pending.is_empty() {
            break;
        }
        // 换通道: mark 轮换 (plain/explicit netId), TCP/UDP 面,
        // 上游扩容, 并发降档 (限流面)。
        rotate_egress_mark();
        if round == 1 {
            set_tcp_only(true);
        } else {
            set_tcp_only(false);
            for extra in ["114.114.114.114", "1.1.1.1"] {
                if !upstreams.iter().any(|u| u == extra) {
                    upstreams.push(extra.to_string());
                }
            }
        }
        concurrency = (concurrency / 4).max(8);
        let sleep_s = (cfg.retry_sleep_s.max(0) as u64) * (round as u64);
        if sleep_s > 0 {
            std::thread::sleep(Duration::from_secs(sleep_s));
        }
        deadline = (Instant::now() + Duration::from_secs((budget_s / 2).max(60)))
            .min(hard_deadline);
        if Instant::now() >= hard_deadline {
            break;
        }
    }
    set_tcp_only(false);
    // 重试后仍大面积失败才保留熔断定性; 恢复了不冒充出口死。
    let abort_note = if mass_fail {
        Some(abort_note.unwrap_or("dns_mass_fail_abort"))
    } else {
        None
    };
    let outcomes: Vec<TaskOutcome> = tasks
        .into_iter()
        .zip(results)
        .map(|(task, result)| TaskOutcome { task, result })
        .collect();

    let mut fail_examples: Vec<String> = Vec::new();
    let mut budget_exhausted = false;
    // r50: stale drops applied in one pass after the loop.
    let mut drop_stale: HashSet<(u8, String)> = HashSet::new();
    for o in outcomes {
        let result = match o.result {
            None => {
                budget_exhausted = true;
                continue;
            }
            Some(r) => r,
        };
        st.queried += 1;
        if result.budget_hit {
            budget_exhausted = true;
        }
        match result.status {
            QueryStatus::Ok => {
                st.query_ok += 1;
                drop_stale.insert((o.task.kind, o.task.domain.clone()));
                let mut kept = 0;
                for a in &result.answers {
                    // fix54r46: shared-CDN answers stay out of the
                    // block table; allow side keeps them as veto.
                    if o.task.kind == b'b' && a.shared_cdn {
                        continue;
                    }
                    kept += 1;
                    // Bogus IPs enter the cache too; build_list drops them.
                    c.entries.push(CacheEntry {
                        kind: o.task.kind,
                        ip: a.ip,
                        expire: start_epoch + cfg.clamp_ttl(a.ttl),
                        domain: o.task.domain.clone(),
                    });
                }
                // r124: Ok 但无 v6 答案落 :: 负缓存,分族 hit 才不反复补查
                if !result.answers.iter().any(|a| a.ip.is_ipv6()) {
                    c.entries.push(CacheEntry {
                        kind: o.task.kind,
                        ip: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                        expire: start_epoch + neg_ttl(o.task.kind, &o.task.domain),
                        domain: o.task.domain.clone(),
                    });
                }
                if kept == 0 {
                    // r49: resolved but all shared-CDN: short
                    // negative entry defers the recheck.
                    c.entries.push(negative_entry(o.task.kind, &o.task.domain, start_epoch));
                }
            }
            QueryStatus::NoData => {
                st.fail_nodata += 1;
                drop_stale.insert((o.task.kind, o.task.domain.clone()));
                // r49: definitive NXDOMAIN/NODATA writes a short
                // negative entry; timeouts/SERVFAIL never do.
                c.entries.push(negative_entry(o.task.kind, &o.task.domain, start_epoch));
                fail_examples.push(o.task.domain.clone());
            }
            QueryStatus::Fail => {
                st.query_fail += 1;
                fail_examples.push(o.task.domain.clone());
            }
        }
    }
    drop_stale_batch(c, &drop_stale);
    st.fail_domains = st.query_fail + st.fail_nodata;
    fail_examples.sort();
    fail_examples.truncate(5);
    st.fail_examples = fail_examples.join(",");
    if let Some(note) = abort_note {
        // r161/r168/r169 熔断定性 (见 classify_abort):
        // dns_egress_dead_abort / dns_block_hijack_abort /
        // dns_mass_fail_abort, 提前停保留旧缓存别烧满预算。
        st.note = note.to_string();
    } else if budget_exhausted {
        st.note = "budget_exhausted".to_string();
    }
}

/// 3 block : 1 allow interleave (r37).
fn interleave_tasks(allow: Vec<QueryTask>, block: Vec<QueryTask>) -> Vec<QueryTask> {
    let mut out = Vec::with_capacity(allow.len() + block.len());
    let mut allow = allow.into_iter();
    let mut block = block.into_iter().peekable();
    loop {
        let mut progressed = false;
        for _ in 0..3 {
            if let Some(t) = block.next() {
                out.push(t);
                progressed = true;
            }
        }
        if let Some(t) = allow.next() {
            out.push(t);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    out
}

/// r50 tiers: 1 = stale positive, 2 = stale negative only;
/// absent = tier 0 (no entry, queried first).
fn stale_tiers(c: &Cache) -> HashMap<(u8, String), usize> {
    let mut tiers: HashMap<(u8, String), usize> = HashMap::new();
    for e in &c.entries {
        if !c.is_stale_entry(e) {
            continue;
        }
        let k = (e.kind, e.domain.clone());
        if e.is_negative() {
            tiers.entry(k).or_insert(2);
        } else {
            tiers.insert(k, 1);
        }
    }
    tiers
}

fn order_by_tier(
    keys: Vec<String>,
    kind: u8,
    hits: &HashSet<(u8, String)>,
    tiers: &HashMap<(u8, String), usize>,
    start_epoch: i64,
) -> Vec<String> {
    let mut buckets: [Vec<String>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for d in keys {
        let k = (kind, d.clone());
        if hits.contains(&k) {
            continue;
        }
        buckets[*tiers.get(&k).unwrap_or(&0)].push(d);
    }
    let mut out = Vec::new();
    for b in buckets {
        out.extend(spread_by_parent(rotate_keys(b, start_epoch)));
    }
    out
}

fn drop_stale_batch(c: &mut Cache, drop: &HashSet<(u8, String)>) {
    if drop.is_empty() {
        return;
    }
    let loaded_at = c.loaded_at;
    c.entries.retain(|e| {
        !(loaded_at > 0 && e.expire <= loaded_at && drop.contains(&(e.kind, e.domain.clone())))
    });
}

/// Hour-bucket rotation (fix55-taskB): offset=(hour*7919)%n.
fn rotate_keys(keys: Vec<String>, start_epoch: i64) -> Vec<String> {
    let n = keys.len();
    if n <= 1 {
        return keys;
    }
    let mut off = ((start_epoch / 3600 * 7919) % n as i64) as i64;
    if off < 0 {
        off += n as i64;
    }
    let off = off as usize;
    if off == 0 {
        return keys;
    }
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&keys[off..]);
    out.extend_from_slice(&keys[..off]);
    out
}

/// Registrable-domain approximation: last two labels, or three
/// when the last two are a shared suffix (com.cn, co.uk, ...).
fn parent_domain(d: &str) -> String {
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() <= 2 {
        return d.to_string();
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if store::shared_suffix_bare_contains(&last2) {
        format!("{}.{}", labels[labels.len() - 3], last2)
    } else {
        last2
    }
}

/// Round-robin across parent domains (r49): any budget-truncated
/// prefix covers distinct IP pools, not one alphabetical cluster.
fn spread_by_parent(keys: Vec<String>) -> Vec<String> {
    if keys.len() <= 2 {
        return keys;
    }
    let mut groups: HashMap<String, std::collections::VecDeque<String>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for k in &keys {
        let p = parent_domain(k);
        if !groups.contains_key(&p) {
            order.push(p.clone());
        }
        groups.entry(p).or_default().push_back(k.clone());
    }
    let mut out = Vec::with_capacity(keys.len());
    while out.len() < keys.len() {
        let mut next = Vec::new();
        for p in order {
            let g = groups.get_mut(&p).unwrap();
            out.push(g.pop_front().unwrap());
            if !g.is_empty() {
                next.push(p);
            }
        }
        order = next;
    }
    out
}

fn seed_literal_entries(cfg: &Config, ds: &DomainSets, c: &mut Cache, start_epoch: i64) {
    let hits = c.hit_set();
    // 字面 IP 已在缓存时不重复注入（hit_set 对孤 v4 正条目不算
    // hit，旧版每次 restore 翻倍 cache_total，r152 1009->2018）
    let existing: HashSet<(u8, std::net::IpAddr, String)> =
        c.entries.iter().map(|e| (e.kind, e.ip, e.domain.clone())).collect();
    for (kind, set) in [(b'b', &ds.block), (b'a', &ds.allow)] {
        for d in set {
            if hits.contains(&(kind, d.clone())) {
                continue;
            }
            if let Some(ip) = parse_addr_go(d) {
                if existing.contains(&(kind, ip, d.clone())) {
                    continue;
                }
                c.entries.push(CacheEntry {
                    kind,
                    ip,
                    expire: start_epoch + cfg.ttl_max,
                    domain: d.clone(),
                });
            }
        }
    }
}

/// r49 negative TTL: allow flat 30min; block 30min + FNV jitter
/// up to 90min so mass expiry doesn't re-flood one round.
fn neg_ttl(kind: u8, domain: &str) -> i64 {
    // r154: 负缓存 2h 起（旧 30min 起），覆盖刷新间隔防每轮重查
    // 同批 NXDOMAIN 域名；抖动摊开到期时刻。
    if kind == b'a' {
        return 7200;
    }
    // FNV-1a 32
    let mut h: u32 = 2166136261;
    for b in domain.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    7200 + (h % 7200) as i64
}

fn negative_entry(kind: u8, domain: &str, start_epoch: i64) -> CacheEntry {
    CacheEntry {
        kind,
        ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        expire: start_epoch + neg_ttl(kind, domain),
        domain: domain.to_string(),
    }
}

/// r50: a task starting with <50ms of budget left is Skipped,
/// not an artificial QueryFail.
const MIN_QUERY_WINDOW: Duration = Duration::from_millis(50);

/// r169 熔断定性样本门槛: egress_dead 须 allow 与 block 各查过
/// >=64 且全败 (无一 conclusive)。allow 样本不足时先不定性:
/// block 任务跳过保预算, allow 继续查凑样本; allow 凑不满
/// (名单小/耗尽) 仍全败只报 dns_mass_fail_abort, 不冒充出口死。
const EGRESS_MIN_SAMPLE: usize = 64;
/// block 查满此数无一 conclusive 即跳过剩余 block (r161 阈值)。
const BLOCK_MASS_FAIL: usize = 192;

/// 熔断分类 (conclusive = Ok 或 NoData, 即上游有确定应答;
/// NXDOMAIN/NODATA 说明出口活, 不算全败)。
/// block_mass_skipped = 曾因 block 大面积失败跳过剩余 block。
fn classify_abort(
    block_done: usize,
    block_conclusive: usize,
    allow_done: usize,
    allow_conclusive: usize,
    block_mass_skipped: bool,
) -> Option<&'static str> {
    if block_done >= EGRESS_MIN_SAMPLE
        && allow_done >= EGRESS_MIN_SAMPLE
        && block_conclusive == 0
        && allow_conclusive == 0
    {
        // 两类各 >=64 全败 = DNS 出口死了 (诊断 1457/1511)。
        Some("dns_egress_dead_abort")
    } else if block_mass_skipped && allow_conclusive > 0 {
        // r161: 拦截全败、放行能成 = DNS 被劫持/自拦面。
        Some("dns_block_hijack_abort")
    } else if block_mass_skipped {
        // allow 样本不足以定 egress (或 allow 也全败但 <64):
        // 只报大面积失败, 不定性出口死。
        Some("dns_mass_fail_abort")
    } else {
        None
    }
}

#[derive(Default)]
struct AbortCounters {
    block_done: std::sync::atomic::AtomicUsize,
    block_conclusive: std::sync::atomic::AtomicUsize,
    allow_done: std::sync::atomic::AtomicUsize,
    allow_conclusive: std::sync::atomic::AtomicUsize,
    block_mass_skipped: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
fn run_tasks(
    cfg: &Config,
    tasks: Vec<QueryTask>,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
) -> (Vec<TaskOutcome>, Option<&'static str>) {
    run_tasks_channel(cfg.concurrency, &cfg.upstreams, tasks, budget_deadline, exch)
}

/// r171: 并发/上游参数化, 换通道重试轮降并发、扩上游用。
fn run_tasks_channel(
    concurrency: i64,
    upstreams_cfg: &[String],
    tasks: Vec<QueryTask>,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
) -> (Vec<TaskOutcome>, Option<&'static str>) {
    let n = tasks.len();
    let workers = (concurrency.max(1) as usize).min(n.max(1));
    let (job_tx, job_rx) = std::sync::mpsc::channel::<QueryTask>();
    let job_rx = Arc::new(std::sync::Mutex::new(job_rx));
    let (out_tx, out_rx) = std::sync::mpsc::channel::<TaskOutcome>();
    let upstreams: Arc<Vec<String>> = Arc::new(upstreams_cfg.to_vec());
    let counters = Arc::new(AbortCounters::default());

    let mut handles = Vec::new();
    for _ in 0..workers {
        let job_rx = Arc::clone(&job_rx);
        let out_tx = out_tx.clone();
        let exch = Arc::clone(exch);
        let upstreams = Arc::clone(&upstreams);
        let counters = Arc::clone(&counters);
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || loop {
                let task = {
                    let rx = job_rx.lock().unwrap();
                    rx.recv()
                };
                let task = match task {
                    Ok(t) => t,
                    Err(_) => break,
                };
                if budget_deadline.saturating_duration_since(Instant::now()) < MIN_QUERY_WINDOW {
                    let _ = out_tx.send(TaskOutcome { task, result: None });
                    continue;
                }
                use std::sync::atomic::Ordering::Relaxed;
                let block_done = counters.block_done.load(Relaxed);
                let block_conclusive = counters.block_conclusive.load(Relaxed);
                let allow_done = counters.allow_done.load(Relaxed);
                let allow_conclusive = counters.allow_conclusive.load(Relaxed);
                // r169 egress 熔断: allow/block 各查过 >=64 且全败
                // 才定出口死, 剩余任务全跳过别烧预算/洪泛上游。
                // (旧 r168 合计 >=384 全败就定性, allow 样本可能
                // 极少, 会把劫持面误报成出口死。)
                if block_done >= EGRESS_MIN_SAMPLE
                    && allow_done >= EGRESS_MIN_SAMPLE
                    && block_conclusive == 0
                    && allow_conclusive == 0
                {
                    let _ = out_tx.send(TaskOutcome { task, result: None });
                    continue;
                }
                // block 大面积失败: 跳过剩余 block 保预算, 但
                // allow 继续查——allow 能成是劫持面, allow 凑满
                // 64 全败才升级 egress, 凑不满只报 mass_fail。
                if task.kind == b'b'
                    && block_done >= BLOCK_MASS_FAIL
                    && block_conclusive == 0
                {
                    counters.block_mass_skipped.store(true, Relaxed);
                    let _ = out_tx.send(TaskOutcome { task, result: None });
                    continue;
                }
                let result = query_domain(&upstreams, &task.domain, budget_deadline, &exch);
                // conclusive = 有确定应答 (Ok/NoData), 出口活。
                let conclusive = result.status != QueryStatus::Fail;
                if task.kind == b'b' {
                    counters.block_done.fetch_add(1, Relaxed);
                    if conclusive {
                        counters.block_conclusive.fetch_add(1, Relaxed);
                    }
                } else {
                    counters.allow_done.fetch_add(1, Relaxed);
                    if conclusive {
                        counters.allow_conclusive.fetch_add(1, Relaxed);
                    }
                }
                let _ = out_tx.send(TaskOutcome { task, result: Some(result) });
            });
        if let Ok(h) = handle {
            handles.push(h);
        }
    }
    drop(out_tx);
    for t in tasks {
        let _ = job_tx.send(t);
    }
    drop(job_tx);
    let mut out = Vec::with_capacity(n);
    for o in out_rx {
        out.push(o);
    }
    for h in handles {
        let _ = h.join();
    }
    use std::sync::atomic::Ordering::Relaxed;
    let abort_note = classify_abort(
        counters.block_done.load(Relaxed),
        counters.block_conclusive.load(Relaxed),
        counters.allow_done.load(Relaxed),
        counters.allow_conclusive.load(Relaxed),
        counters.block_mass_skipped.load(Relaxed),
    );
    (out, abort_note)
}

fn count_existing_list(data_dir: &Path) -> (i64, i64) {
    let raw = match std::fs::read(data_dir.join("run/ipblock.list")) {
        Ok(r) => r,
        Err(_) => return (0, 0),
    };
    let text = String::from_utf8_lossy(&raw);
    let mut n4 = 0i64;
    let mut n6 = 0i64;
    for line in text.split('\n') {
        if line.starts_with("4\t") {
            n4 += 1;
        } else if line.starts_with("6\t") {
            n6 += 1;
        }
    }
    (n4, n6)
}

/// r61: shrink guard accepts after 12h of continuous tripping.
const SHRINK_ACCEPT_AFTER_S: i64 = 12 * 3600;
const SHRINK_MARK_FILE: &str = "run/ipblock.shrink";

fn shrink_guard_expired(data_dir: &Path, now_epoch: i64) -> bool {
    let path = data_dir.join(SHRINK_MARK_FILE);
    if let Ok(raw) = std::fs::read(&path) {
        let text = String::from_utf8_lossy(&raw);
        // Go fmt.Sscanf("%d"): leading integer, trailing junk ok.
        if let Some(since) = scan_leading_int(text.trim()) {
            if since > 0 && since <= now_epoch {
                return now_epoch - since >= SHRINK_ACCEPT_AFTER_S;
            }
        }
    }
    let _ = write_file_atomic(data_dir, SHRINK_MARK_FILE, &format!("{}\n", now_epoch));
    false
}

fn scan_leading_int(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let mut i = 0;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        i += 1;
    }
    let start_digits = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start_digits {
        return None;
    }
    s[..i].parse().ok()
}

fn clear_shrink_mark(data_dir: &Path) {
    let _ = std::fs::remove_file(data_dir.join(SHRINK_MARK_FILE));
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns::{DnsAnswer, DnsResponse, QTYPE_A};

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nora-ipblock-main-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(dir: &Path, name: &str, content: &str) {
        // r222: fixture 按新布局落位
        let rel = if name.contains('/') || matches!(name, "config" | "ipcache.tsv") {
            name.to_string()
        } else if name.ends_with(".txt") {
            format!("lists/{name}")
        } else {
            format!("run/{name}")
        };
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, content).unwrap();
    }

    fn fake_exch() -> Arc<ExchangeFn> {
        // ads.example.com -> 1.2.3.4 (ttl 60) + v6; good.example.com
        // -> 1.2.3.4 veto + 8.8.8.8; gone -> NXDOMAIN.
        Arc::new(|_addr, domain, qtype, _dl| {
            let mk = |ip: &str, ttl: u32| DnsAnswer {
                ip: parse_addr_go(ip).unwrap(),
                ttl,
                shared_cdn: false,
            };
            match (domain, qtype) {
                ("ads.example.com", QTYPE_A) => Ok(DnsResponse {
                    rcode: 0,
                    truncated: false,
                    answers: vec![mk("1.2.3.4", 60)],
                }),
                ("ads.example.com", _) => Ok(DnsResponse {
                    rcode: 0,
                    truncated: false,
                    answers: vec![mk("2606:4700:4700::1111", 999999)],
                }),
                ("good.example.com", QTYPE_A) => Ok(DnsResponse {
                    rcode: 0,
                    truncated: false,
                    answers: vec![mk("1.2.3.4", 300), mk("8.8.8.8", 300)],
                }),
                ("good.example.com", _) => Ok(DnsResponse {
                    rcode: 0,
                    truncated: false,
                    answers: vec![],
                }),
                ("gone.example.com", _) => Ok(DnsResponse {
                    rcode: 3,
                    truncated: false,
                    answers: vec![],
                }),
                _ => Ok(DnsResponse { rcode: 0, truncated: false, answers: vec![] }),
            }
        })
    }

    fn run_cli(args: &[&str], exch: &Arc<ExchangeFn>) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = run(&args, &mut out, &mut err, exch);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn version_usage_and_flag_errors() {
        let exch = fake_exch();
        let (code, out, _) = run_cli(&["-version"], &exch);
        assert_eq!((code, out.as_str()), (0, "nora-ipblock 0.1.0-beta23-r16\n"));
        let (code, out, err) = run_cli(&[], &exch);
        assert_eq!(code, 2);
        assert_eq!(out, "");
        assert!(err.starts_with("Usage: nora-ipblock -data <dir>"), "{err}");
        assert!(err.contains("-data string"), "{err}");
        let (code, _, err) = run_cli(&["-nope"], &exch);
        assert_eq!(code, 2);
        assert!(err.starts_with("flag provided but not defined: -nope\n"), "{err}");
        let (code, _, _) = run_cli(&["-h"], &exch);
        assert_eq!(code, 0);
        // Mode priority: status beats flush; version beats all.
        let d = temp_dir("prio");
        let ds = d.to_string_lossy().to_string();
        let (code, out, _) = run_cli(&["-data", &ds, "-flush", "-status"], &exch);
        assert_eq!((code, out.as_str()), (0, "ok=0 error=no_state\n"));
        // Bool flag with explicit value; positional stops parsing.
        let (code, out, _) = run_cli(&["-version=false", "-status", "-data", &ds], &exch);
        assert_eq!((code, out.as_str()), (0, "ok=0 error=no_state\n"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_and_flush() {
        let exch = fake_exch();
        let d = temp_dir("flush");
        let ds = d.to_string_lossy().to_string();
        write(&d, "ipcache.tsv", "# x\nb\t1.2.3.4\t9999999999\tads.example.com\n");
        write(&d, "ipblock.state", "last_run=x\nkind=refresh\nok=1\n");
        let (code, out, _) = run_cli(&["-data", &ds, "-status"], &exch);
        assert_eq!((code, out.as_str()), (0, "last_run=x\nkind=refresh\nok=1\n"));
        let (code, out, _) = run_cli(&["-data", &ds, "-flush"], &exch);
        assert_eq!((code, out.as_str()), (0, "ok=1 flushed=1\n"));
        assert!(!d.join("ipcache.tsv").exists());
        let list = std::fs::read_to_string(d.join("run/ipblock.list")).unwrap();
        assert_eq!(list, format!("{}\n", store::LIST_HEADER));
        // state preserved by flush
        assert!(d.join("run/ipblock.state").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn restore_exact_output() {
        let exch = fake_exch();
        let d = temp_dir("restore");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n");
        write(&d, "blocklist.txt", "ads.example.com\nneg.example.com\n");
        write(&d, "whitelist.txt", "good.example.com\n");
        let future = now_epoch() + 86400;
        write(
            &d,
            "ipcache.tsv",
            &format!(
                "# hdr\nb\t1.2.3.4\t{f}\tads.example.com\nb\t8.8.8.8\t{f}\tads.example.com\n\
                 b\t2606:4700:4700::1111\t{f}\tads.example.com\n\
                 b\t0.0.0.0\t{f}\tneg.example.com\n\
                 b\t198.18.0.9\t{f}\tads.example.com\n\
                 a\t8.8.8.8\t{f}\tgood.example.com\n",
                f = future
            ),
        );
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0);
        assert_eq!(out, "ok=1 kind=restore ips4=1 ips6=1 vetoed=1 queried=0 fail=0 note=ok\n");
        let list = std::fs::read_to_string(d.join("run/ipblock.list")).unwrap();
        assert_eq!(
            list,
            format!("{}\n4\t1.2.3.4\n6\t2606:4700:4700::1111\n", store::LIST_HEADER)
        );
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        for want in [
            "kind=restore", "ok=1", "note=ok", "upstream=223.5.5.5",
            "domains_block=2", "domains_allow=1", "ips4=1", "ips6=1",
            "ips_vetoed=1", "skipped_shared=0",
            "files_missing=user_blocklist.txt,user_whitelist.txt,safety_whitelist.txt",
        ] {
            assert!(state.contains(want), "state missing {want}:\n{state}");
        }
        // Field order: last_run first, last_refresh_* appended last (r169).
        assert!(state.starts_with("last_run="));
        assert!(state.contains("skipped_shared=0\nlast_refresh_queried=0\n"), "{state}");
        assert!(state.contains("last_refresh_epoch=0\n"), "{state}");
        // r171 诊断字段追加在末尾。
        assert!(state.contains("refresh_rounds=0\n"), "{state}");
        assert!(state.contains("retained_old_ips=0\n"), "{state}");
        assert!(state.contains("egress_mark=0x"), "{state}");
        assert!(state.trim_end().ends_with("other=0"), "{state}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refresh_fake_upstream_and_negative_cache() {
        let exch = fake_exch();
        let d = temp_dir("refresh");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n");
        write(&d, "blocklist.txt", "ads.example.com\ngone.example.com\n*.wild.example.com\n");
        write(&d, "whitelist.txt", "good.example.com\n");
        let before = now_epoch();
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        // ads v4 vetoed by good, v6 kept; gone nodata fail.
        assert_eq!(
            out,
            "ok=1 kind=refresh ips4=0 ips6=1 vetoed=1 queried=3 fail=1 note=ok\n"
        );
        let cache = std::fs::read_to_string(d.join("ipcache.tsv")).unwrap();
        // Negative entry for gone, marker only.
        assert!(cache.contains("b\t0.0.0.0\t"), "{cache}");
        assert!(cache.contains("gone.example.com"), "{cache}");
        // TTL clamp: ads v4 ttl 60 -> expire ~ before+7200 (r154).
        for line in cache.lines() {
            if line.starts_with("b\t1.2.3.4\t") {
                let expire: i64 = line.split('\t').nth(2).unwrap().parse().unwrap();
                assert!((before + 7200..=before + 7205).contains(&expire), "{expire}");
            }
        }
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        for want in ["skipped_wildcard=1", "queried=3", "query_ok=2",
                     "fail_nodata=1", "fail_examples=gone.example.com"] {
            assert!(state.contains(want), "state missing {want}:\n{state}");
        }
        // Second round: all cache hits, nothing queried.
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0);
        assert_eq!(
            out,
            "ok=1 kind=refresh ips4=0 ips6=1 vetoed=1 queried=0 fail=0 note=ok\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn restore_preserves_last_refresh_evidence() {
        // r169 诊断 1511: refresh 全败证据被同秒 restore 刷掉。
        let exch = fake_exch();
        let d = temp_dir("last-refresh");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n");
        write(&d, "blocklist.txt", "ads.example.com\ngone.example.com\n");
        write(&d, "whitelist.txt", "good.example.com\n");
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        for want in [
            "last_refresh_queried=3",
            "last_refresh_query_ok=2",
            "last_refresh_query_fail=0",
            "last_refresh_note=ok",
        ] {
            assert!(state.contains(want), "state missing {want}:\n{state}");
        }
        let epoch_line = state
            .lines()
            .find(|l| l.starts_with("last_refresh_epoch="))
            .unwrap()
            .to_string();
        assert_ne!(epoch_line, "last_refresh_epoch=0", "{state}");
        // restore: queried 刷成 0, last_refresh_* 原样保留。
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("queried=0"), "{out}");
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        assert!(state.contains("\nqueried=0\n"), "{state}");
        for want in [
            "last_refresh_queried=3",
            "last_refresh_query_ok=2",
            "last_refresh_note=ok",
            epoch_line.as_str(),
        ] {
            assert!(state.contains(want), "restore lost {want}:\n{state}");
        }
        // 旧格式 state (无 last_refresh_*) 后 restore 不报错、补默认。
        write(&d, "ipblock.state", "kind=refresh\nqueried=447\nnote=dns_egress_dead_abort\n");
        let (code, _, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0);
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        assert!(state.contains("last_refresh_queried=0"), "{state}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn classify_abort_requires_both_samples_for_egress() {
        // 两类各 >=64 全败才定 egress。
        assert_eq!(classify_abort(64, 0, 64, 0, false), Some("dns_egress_dead_abort"));
        assert_eq!(classify_abort(336, 0, 111, 0, true), Some("dns_egress_dead_abort"));
        // allow 样本不足: 不定 egress, 只报 mass_fail。
        assert_eq!(classify_abort(384, 0, 10, 0, true), Some("dns_mass_fail_abort"));
        assert_eq!(classify_abort(192, 0, 63, 0, true), Some("dns_mass_fail_abort"));
        // block 样本不足同理。
        assert_eq!(classify_abort(63, 0, 500, 0, false), None);
        // allow 能成 = 劫持面; 任一类有 conclusive 都不是 egress。
        assert_eq!(classify_abort(192, 0, 64, 1, true), Some("dns_block_hijack_abort"));
        assert_eq!(classify_abort(192, 1, 64, 0, false), None);
        assert_eq!(classify_abort(10, 0, 10, 0, false), None);
    }

    #[test]
    fn run_tasks_mass_fail_allow_sample_insufficient() {
        // block 300 全败、allow 只有 10 个也全败: allow 继续查完
        // 凑样本, block 剩余跳过保预算, 定性 mass_fail 非 egress。
        let exch: Arc<ExchangeFn> =
            Arc::new(|_a, _d, _q, _dl| Err(dns::ERR_TIMEOUT.to_string()));
        let cfg = Config { concurrency: 8, ..Default::default() };
        let allow: Vec<QueryTask> = (0..10)
            .map(|i| QueryTask { kind: b'a', domain: format!("a{i}.example.com") })
            .collect();
        let block: Vec<QueryTask> = (0..300)
            .map(|i| QueryTask { kind: b'b', domain: format!("b{i}.example.com") })
            .collect();
        let tasks = interleave_tasks(allow, block);
        let (outcomes, note) =
            run_tasks(&cfg, tasks, Instant::now() + Duration::from_secs(30), &exch);
        assert_eq!(note, Some("dns_mass_fail_abort"));
        let queried_allow = outcomes
            .iter()
            .filter(|o| o.task.kind == b'a' && o.result.is_some())
            .count();
        assert_eq!(queried_allow, 10); // allow 全查, 没被熔断跳过
        let queried_block = outcomes
            .iter()
            .filter(|o| o.task.kind == b'b' && o.result.is_some())
            .count();
        assert!(
            queried_block < 300,
            "block 应被熔断跳过保预算, 实查 {queried_block}"
        );
    }

    #[test]
    fn run_tasks_egress_dead_both_samples_full() {
        // allow/block 各 >=64 全败: 定 egress, 剩余任务跳过。
        let exch: Arc<ExchangeFn> =
            Arc::new(|_a, _d, _q, _dl| Err(dns::ERR_TIMEOUT.to_string()));
        let cfg = Config { concurrency: 8, ..Default::default() };
        let allow: Vec<QueryTask> = (0..200)
            .map(|i| QueryTask { kind: b'a', domain: format!("a{i}.example.com") })
            .collect();
        let block: Vec<QueryTask> = (0..600)
            .map(|i| QueryTask { kind: b'b', domain: format!("b{i}.example.com") })
            .collect();
        let tasks = interleave_tasks(allow, block);
        let (outcomes, note) =
            run_tasks(&cfg, tasks, Instant::now() + Duration::from_secs(30), &exch);
        assert_eq!(note, Some("dns_egress_dead_abort"));
        let queried = outcomes.iter().filter(|o| o.result.is_some()).count();
        assert!(queried < 800, "应提前熔断, 实查 {queried}");
        assert!(queried >= 128, "两类样本应凑满, 实查 {queried}");
    }

    #[test]
    fn literal_seed_and_shared_skip() {
        let exch = fake_exch();
        let d = temp_dir("literal");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n");
        write(
            &d,
            "blocklist.txt",
            "45.33.32.5\n198.18.0.9\nx.cloudfront.net\n",
        );
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0, "{out}");
        // Literal public IP in list even on restore; bogus literal
        // seeded but filtered; cloudfront name not queried.
        let list = std::fs::read_to_string(d.join("run/ipblock.list")).unwrap();
        assert!(list.contains("4\t45.33.32.5\n"), "{list}");
        assert!(!list.contains("198.18"), "{list}");
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("queried=0"), "{out}");
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        assert!(state.contains("skipped_shared=1"), "{state}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shrink_guard_keeps_old_list_writes_cache() {
        let exch = fake_exch();
        let d = temp_dir("shrink");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n");
        write(&d, "blocklist.txt", "ads.example.com\n");
        // Old list with 150 entries.
        let mut old = format!("{}\n", store::LIST_HEADER);
        for i in 0..150 {
            old.push_str(&format!("4\t45.33.{}.{}\n", i / 250, i % 250 + 1));
        }
        write(&d, "ipblock.list", &old);
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("ips4=150"), "{out}");
        assert!(out.contains("note=kept_old_shrink"), "{out}");
        assert_eq!(std::fs::read_to_string(d.join("run/ipblock.list")).unwrap(), old);
        assert!(d.join("ipcache.tsv").exists()); // cache still written
        assert!(d.join("run/ipblock.shrink").exists()); // first sighting stamped
        // Stamp older than 12h: shrink accepted, mark cleared.
        write(&d, "ipblock.shrink", &format!("{}\n", now_epoch() - 13 * 3600));
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("note=shrink_accepted_after_timeout"), "{out}");
        assert!(!d.join("run/ipblock.shrink").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refresh_retry_switches_channel_and_recovers() {
        // r171 诊断 1600 回归: 首轮批量全 REFUSED 快速失败,
        // 不等 2h 周期, 换通道重试 (轮3 扩上游到 114 才活)。
        let _g = dns::EXCHANGE_TEST_LOCK.lock().unwrap();
        let exch: Arc<ExchangeFn> = Arc::new(|addr, domain, qtype, _dl| {
            if addr.ip().to_string() == "114.114.114.114" {
                if qtype == QTYPE_A {
                    // allow/block 不同 IP, 免 allow 否决 block 答案。
                    let ip = if domain.starts_with('b') { "45.33.32.5" } else { "45.33.32.6" };
                    Ok(DnsResponse {
                        rcode: 0,
                        truncated: false,
                        answers: vec![DnsAnswer {
                            ip: parse_addr_go(ip).unwrap(),
                            ttl: 300,
                            shared_cdn: false,
                        }],
                    })
                } else {
                    Ok(DnsResponse { rcode: 0, truncated: false, answers: vec![] })
                }
            } else {
                // 拦截面快速 REFUSED (非超时)。
                Ok(DnsResponse { rcode: 5, truncated: false, answers: vec![] })
            }
        });
        let d = temp_dir("retry-recover");
        let ds = d.to_string_lossy().to_string();
        write(
            &d,
            "config",
            "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=119.29.29.29\n\
             IPBLOCK_RETRY_SLEEP_S=0\nIPBLOCK_CONCURRENCY=16\n",
        );
        let block: String = (0..300).map(|i| format!("b{i}.example.com\n")).collect();
        let allow: String = (0..100).map(|i| format!("a{i}.example.com\n")).collect();
        write(&d, "blocklist.txt", &block);
        write(&d, "whitelist.txt", &allow);
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("dns_egress_dead_abort"), "{out}");
        assert!(out.contains("queried=400"), "{out}");
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        assert!(state.contains("refresh_rounds=3\n"), "{state}");
        assert!(state.contains("query_ok=400\n"), "{state}");
        let list = std::fs::read_to_string(d.join("run/ipblock.list")).unwrap();
        assert!(list.contains("4\t45.33.32.5\n"), "{list}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn refresh_mass_fail_merges_old_list_no_collapse() {
        // r171: 全败且重试关掉时, 旧清单 150 条合并保留,
        // 不塌到本轮小清单; 熔断定性保留在 note。
        let exch: Arc<ExchangeFn> = Arc::new(|_a, _d, _q, _dl| {
            Ok(DnsResponse { rcode: 5, truncated: false, answers: vec![] })
        });
        let d = temp_dir("merge-nocollapse");
        let ds = d.to_string_lossy().to_string();
        write(
            &d,
            "config",
            "IPBLOCK_UPSTREAM=223.5.5.5\nIPBLOCK_UPSTREAM2=\n\
             IPBLOCK_RETRY_ROUNDS=0\nIPBLOCK_CONCURRENCY=16\n",
        );
        let block: String = (0..300).map(|i| format!("b{i}.example.com\n")).collect();
        let allow: String = (0..100).map(|i| format!("a{i}.example.com\n")).collect();
        write(&d, "blocklist.txt", &block);
        write(&d, "whitelist.txt", &allow);
        let mut old = format!("{}\n", store::LIST_HEADER);
        for i in 0..150 {
            old.push_str(&format!("4\t45.33.0.{}\n", i + 1));
        }
        write(&d, "ipblock.list", &old);
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("ips4=150"), "{out}");
        assert!(out.contains("note=dns_egress_dead_abort"), "{out}");
        let list = std::fs::read_to_string(d.join("run/ipblock.list")).unwrap();
        assert_eq!(list.lines().filter(|l| l.starts_with("4\t")).count(), 150);
        let state = std::fs::read_to_string(d.join("run/ipblock.state")).unwrap();
        assert!(state.contains("retained_old_ips=150\n"), "{state}");
        assert!(state.contains("refresh_rounds=1\n"), "{state}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn write_list_failed_missing_dir() {
        let exch = fake_exch();
        let (code, out, _) =
            run_cli(&["-data", "/nonexistent-nora-ipblock-dir", "-refresh"], &exch);
        assert_eq!((code, out.as_str()), (1, "ok=0 error=write_list_failed\n"));
    }

    #[test]
    fn check_bad_upstream() {
        let exch = fake_exch();
        let d = temp_dir("check");
        let ds = d.to_string_lossy().to_string();
        write(&d, "config", "IPBLOCK_UPSTREAM=notanip\nIPBLOCK_UPSTREAM2=\n");
        let (code, out, _) = run_cli(&["-data", &ds, "-check"], &exch);
        assert_eq!(code, 1);
        assert!(
            out.starts_with("upstream=notanip ok=0 ms=")
                && out.contains("error=bad upstream \"notanip\""),
            "{out}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn ordering_helpers() {
        // Interleave 3b:1a
        let allow: Vec<QueryTask> = (0..2)
            .map(|i| QueryTask { kind: b'a', domain: format!("a{i}") })
            .collect();
        let block: Vec<QueryTask> = (0..7)
            .map(|i| QueryTask { kind: b'b', domain: format!("b{i}") })
            .collect();
        let kinds: String = interleave_tasks(allow, block)
            .iter()
            .map(|t| t.kind as char)
            .collect();
        assert_eq!(kinds, "bbbabbbab");
        // Parent domain
        assert_eq!(parent_domain("a.b.example.com"), "example.com");
        assert_eq!(parent_domain("a.example.com.cn"), "example.com.cn");
        assert_eq!(parent_domain("example.com"), "example.com");
        // Spread: cluster siblings separated in any prefix.
        let keys: Vec<String> = (0..10)
            .map(|i| format!("s{i}.cluster.com"))
            .chain((0..10).map(|i| format!("x{i}.other{i}.net")))
            .collect();
        let spread = spread_by_parent(keys.clone());
        assert_eq!(spread.len(), keys.len());
        let cluster_in_prefix = spread[..10]
            .iter()
            .filter(|k| k.ends_with("cluster.com"))
            .count();
        assert!(cluster_in_prefix <= 2, "{spread:?}");
        // neg TTL
        assert_eq!(neg_ttl(b'a', "anything.example.com"), 7200);
        let t = neg_ttl(b'b', "gone.example.com");
        assert!((7200..14400).contains(&t));
        assert_eq!(t, neg_ttl(b'b', "gone.example.com")); // deterministic
    }

    #[test]
    fn domains_load_protected_important_wild() {
        let d = temp_dir("domains");
        write(
            &d,
            "blocklist.txt",
            "gifshow.com\nads.gifshow.com\n!important.example.com\n\
             covered.example.org\ncloudfront.net\n",
        );
        write(&d, "whitelist.txt", "example.org\n*-plat.wsukwai.com\n");
        // important.example.com covered by allow suffix? No: allow
        // has example.org only; add coverage via safety file.
        write(&d, "safety_whitelist.txt", "example.com\n");
        let ds = load_domains(&d);
        assert!(!ds.block.contains("gifshow.com")); // protected bare
        assert!(ds.block.contains("ads.gifshow.com")); // sub-domain kept
        assert!(ds.block.contains("important.example.com")); // $important survives
        assert!(!ds.block.contains("covered.example.org")); // allow-covered
        assert!(!ds.block.contains("cloudfront.net")); // shared suffix bare
        assert_eq!(ds.allow_wild, vec!["*-plat.wsukwai.com".to_string()]);
        assert!(ds.allow_covered("x-plat.wsukwai.com"));
        assert_eq!(
            ds.files_missing,
            vec!["user_blocklist.txt".to_string(), "user_whitelist.txt".to_string()]
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
