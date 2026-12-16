//! nora-adblockd — Rust daemon. Subcommands are byte-compatible with
//! the Go daemon (shell scripts and panel grep these strings, e.g.
//! `grep -q parse-rules "$BIN"`).
mod applabel;
mod apprules;
mod boxproxy;
mod config;
mod connlog;
mod daemon;
mod detach;
mod ebpf;
mod fetch;
mod handlers;
mod ipverdict_io;
mod ipt;
mod lists;
mod log;
mod nfqueue;
mod parsecmd;
mod paths;
mod rules;
mod stats;
mod sys;
mod tz;
#[cfg(test)]
mod tests;
mod util;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("--start");
    // Pure helpers first, before timezone init / any logging (Go order).
    match mode {
        "--detach" => std::process::exit(detach::detach_cmd(&args[2..])),
        "--bounded" => std::process::exit(detach::bounded_cmd(&args[2..])),
        _ => {}
    }
    tz::init_timezone();
    let rc = match mode {
        "--version" => {
            println!("{}", paths::DAEMON_VERSION);
            0
        }
        "--stop" => daemon::stop(),
        "--status" => daemon::status(),
        "parse-rules" => parsecmd::parse_rules_cmd(&args[2..]),
        "--ebpf-probe" => ebpf::ebpf_probe_cmd(),
        "fetch" => fetch::fetch_cmd(&args[2..]),
        "probe" => fetch::probe_cmd(&args[2..]),
        "app-labels-batch" => applabel::app_labels_batch_cmd(),
        "app-label" => applabel::app_label_cmd(&args[2..]),
        "--ebpf-detach" => ebpf::ebpf_detach_cmd(),
        _ => daemon::run(),
    };
    std::process::exit(rc);
}
