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
    check_upstream, exchange, is_shared_cdn_name, query_domain, DomainResult, ExchangeFn,
    QueryStatus,
};
use store::{
    build_list, format_ip, load_cache, load_domains, parse_addr_go, render_cache, render_list,
    sorted_keys, write_file_atomic, BuiltList, Cache, CacheEntry, DomainSets, State,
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
    } else if cli.check {
        run_check(&data_dir, stdout, exch)
    } else {
        let _ = write!(stderr, "{}", usage_text());
        2
    }
}

fn run_status(data_dir: &Path, stdout: &mut dyn Write) -> i32 {
    match std::fs::read(data_dir.join("ipblock.state")) {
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

    // r49: IP-literal list entries seed straight into the cache
    // (also on restore: not a query).
    seed_literal_entries(&cfg, &ds, &mut c, start_epoch);

    if kind == "refresh" {
        refresh_query(&cfg, &ds, &mut c, start, start_epoch, &mut st, exch);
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

    let bl = build_list(&c.entries, &ds);
    st.ips4 = bl.ips4.len() as i64;
    st.ips6 = bl.ips6.len() as i64;
    st.ips_vetoed = bl.vetoed;
    let (total, blocked, allowed) = c.counts();
    st.cache_total = total;
    st.cache_blocked = blocked;
    st.cache_allowed = allowed;
    st.stale_kept = c.entries.iter().filter(|e| c.is_stale_entry(e)).count() as i64;
    st.elapsed_ms = start.elapsed().as_millis() as i64;

    // fix54r16 shrink guard + r37 progressive + r61 timeout:
    // fail rate >50% with a smaller list, or new list <70% of old
    // (old >=100): keep the old ipblock.list, but still write the
    // cache so coverage climbs. Shrink guard (not fail guard)
    // accepts after 12h of continuous tripping.
    let (old4, old6) = count_existing_list(data_dir);
    if old4 + old6 >= 100 {
        let old_total = old4 + old6;
        let new_total = st.ips4 + st.ips6;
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
            st.ips4 = old4;
            st.ips6 = old6;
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
    let tasks = interleave_tasks(allow_tasks, block_tasks);
    if tasks.is_empty() {
        return;
    }

    let budget_deadline = start + Duration::from_secs(cfg.budget_s.max(0) as u64);
    let outcomes = run_tasks(cfg, tasks, budget_deadline, exch);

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
    if budget_exhausted {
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
    for (kind, set) in [(b'b', &ds.block), (b'a', &ds.allow)] {
        for d in set {
            if hits.contains(&(kind, d.clone())) {
                continue;
            }
            if let Some(ip) = parse_addr_go(d) {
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
    if kind == b'a' {
        return 1800;
    }
    // FNV-1a 32
    let mut h: u32 = 2166136261;
    for b in domain.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    1800 + (h % 5400) as i64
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

fn run_tasks(
    cfg: &Config,
    tasks: Vec<QueryTask>,
    budget_deadline: Instant,
    exch: &Arc<ExchangeFn>,
) -> Vec<TaskOutcome> {
    let n = tasks.len();
    let workers = (cfg.concurrency.max(1) as usize).min(n.max(1));
    let (job_tx, job_rx) = std::sync::mpsc::channel::<QueryTask>();
    let job_rx = Arc::new(std::sync::Mutex::new(job_rx));
    let (out_tx, out_rx) = std::sync::mpsc::channel::<TaskOutcome>();
    let upstreams: Arc<Vec<String>> = Arc::new(cfg.upstreams.clone());

    let mut handles = Vec::new();
    for _ in 0..workers {
        let job_rx = Arc::clone(&job_rx);
        let out_tx = out_tx.clone();
        let exch = Arc::clone(exch);
        let upstreams = Arc::clone(&upstreams);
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
                let result = query_domain(&upstreams, &task.domain, budget_deadline, &exch);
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
    out
}

fn count_existing_list(data_dir: &Path) -> (i64, i64) {
    let raw = match std::fs::read(data_dir.join("ipblock.list")) {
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
const SHRINK_MARK_FILE: &str = "ipblock.shrink";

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
        std::fs::write(dir.join(name), content).unwrap();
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
        let list = std::fs::read_to_string(d.join("ipblock.list")).unwrap();
        assert_eq!(list, format!("{}\n", store::LIST_HEADER));
        // state preserved by flush
        assert!(d.join("ipblock.state").exists());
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
        let list = std::fs::read_to_string(d.join("ipblock.list")).unwrap();
        assert_eq!(
            list,
            format!("{}\n4\t1.2.3.4\n6\t2606:4700:4700::1111\n", store::LIST_HEADER)
        );
        let state = std::fs::read_to_string(d.join("ipblock.state")).unwrap();
        for want in [
            "kind=restore", "ok=1", "note=ok", "upstream=223.5.5.5",
            "domains_block=2", "domains_allow=1", "ips4=1", "ips6=1",
            "ips_vetoed=1", "skipped_shared=0",
            "files_missing=user_blocklist.txt,user_whitelist.txt,safety_whitelist.txt",
        ] {
            assert!(state.contains(want), "state missing {want}:\n{state}");
        }
        // Field order: last_run first, skipped_shared last.
        assert!(state.starts_with("last_run="));
        assert!(state.trim_end().ends_with("skipped_shared=0"));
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
        // TTL clamp: ads v4 ttl 60 -> expire ~ before+900.
        for line in cache.lines() {
            if line.starts_with("b\t1.2.3.4\t") {
                let expire: i64 = line.split('\t').nth(2).unwrap().parse().unwrap();
                assert!((before + 900..=before + 905).contains(&expire), "{expire}");
            }
        }
        let state = std::fs::read_to_string(d.join("ipblock.state")).unwrap();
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
        let list = std::fs::read_to_string(d.join("ipblock.list")).unwrap();
        assert!(list.contains("4\t45.33.32.5\n"), "{list}");
        assert!(!list.contains("198.18"), "{list}");
        let (code, out, _) = run_cli(&["-data", &ds, "-refresh"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("queried=0"), "{out}");
        let state = std::fs::read_to_string(d.join("ipblock.state")).unwrap();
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
        assert_eq!(std::fs::read_to_string(d.join("ipblock.list")).unwrap(), old);
        assert!(d.join("ipcache.tsv").exists()); // cache still written
        assert!(d.join("ipblock.shrink").exists()); // first sighting stamped
        // Stamp older than 12h: shrink accepted, mark cleared.
        write(&d, "ipblock.shrink", &format!("{}\n", now_epoch() - 13 * 3600));
        let (code, out, _) = run_cli(&["-data", &ds, "-restore"], &exch);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("note=shrink_accepted_after_timeout"), "{out}");
        assert!(!d.join("ipblock.shrink").exists());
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
        assert_eq!(neg_ttl(b'a', "anything.example.com"), 1800);
        let t = neg_ttl(b'b', "gone.example.com");
        assert!((1800..7200).contains(&t));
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
