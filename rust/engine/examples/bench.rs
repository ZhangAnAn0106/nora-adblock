//! 合成 154k 云黑名单 (与真实量级一致) 测 judge 吞吐与内存估算。
//! cargo run --release --example bench
use nora_adblock_engine::lists::{parse_list_text, parse_wildcard_text, ListOptions};
use nora_adblock_engine::Engine;
use std::time::Instant;

fn main() {
    let mut text = String::new();
    for i in 0..154_072 {
        text.push_str(&format!("ad{i}.cdn{}.example{}.com\n", i % 997, i % 5000));
    }
    let t = Instant::now();
    let parsed = parse_list_text(
        &text,
        ListOptions { drop_protected_bare: true, drop_shared_bare: true, collect_wild: false },
    );
    let parse_ms = t.elapsed().as_millis();
    let (wild, _) = parse_wildcard_text(
        &(0..150).map(|i| format!("*tracker{i}*\n")).collect::<String>(),
        true,
    );
    let mut e = Engine::new();
    e.block = parsed.set;
    e.block_wild = wild;
    e.white.add("good.example.com");
    println!(
        "entries={} parse={}ms approx_bytes={} ({:.1} B/entry)",
        e.block.len(),
        parse_ms,
        e.block.approx_bytes(),
        e.block.approx_bytes() as f64 / e.block.len() as f64
    );
    let names: Vec<String> = (0..10_000)
        .map(|i| {
            if i % 2 == 0 {
                format!("x.ad{}.cdn{}.example{}.com", i * 7 % 154_072, (i * 7) % 997, (i * 7) % 5000)
            } else {
                format!("www.site{i}.org")
            }
        })
        .collect();
    let now = 1_700_000_000i64;
    let t = Instant::now();
    let mut hits = 0u64;
    for _ in 0..100 {
        for n in &names {
            hits += e.blocked(n, now) as u64;
        }
    }
    let el = t.elapsed();
    println!(
        "judge: {} calls in {:?} = {:.0} ns/call, hits={}",
        100 * names.len(),
        el,
        el.as_nanos() as f64 / (100 * names.len()) as f64,
        hits
    );
}
