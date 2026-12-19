//! nora-adblockd — Rust daemon. Subcommands are byte-compatible with
//! the Go daemon (shell scripts and panel grep these strings, e.g.
//! `grep -q parse-rules "$BIN"`).
mod applabel;
mod archive;
mod apprules;
mod batch2;
mod boxproxy;
mod cloud;
mod config;
mod connlog;
mod daemon;
mod detach;
mod diag;
mod legacy_ebpf;
mod entry;
mod fetch;
mod handlers;
mod hot;
mod install;
mod ipblk;
mod kdirect;
mod ipverdict_io;
mod ipt;
mod legacy;
mod lists;
mod log;
mod nfqueue;
mod panel;
mod parsecmd;
mod paths;
mod rules;
mod stats;
mod sys;
mod tz;
#[cfg(test)]
mod tests;
mod util;
mod watchdog;
mod xdirect;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("--start");
    // Pure helpers first, before timezone init / any logging (Go order).
    match mode {
        "--detach" => std::process::exit(detach::detach_cmd(&args[2..])),
        "--bounded" => std::process::exit(detach::bounded_cmd(&args[2..])),
        "install-watch" => std::process::exit(detach::install_watch_cmd(&args[2..])),
        _ => {}
    }
    tz::init_timezone();
    // r222: 首启/日常入口先把旧顶层文件搬进 lists/run/log (幂等,
    // 顶层只剩必需时零动作)。排除纯 helper 与显式迁移的安装轨
    // (install/customize/temproot/migrate/post-fs-data/uninstall
    // 对各自目录显式迁移, 防误迁正式轨), --stop/--status 保持
    // 旧守护 pid 语义不迁。
    if !matches!(
        mode,
        "--version" | "--stop" | "--status" | "parse-rules" | "fetch"
            | "probe" | "--ebpf-probe" | "--ebpf-detach" | "install"
            | "customize-install" | "migrate" | "temproot"
            | "post-fs-data" | "uninstall" | "action" | "soft-reboot"
            | "daemon-run" | "emulated-soft-reboot"
    ) {
        let _ = paths::migrate_layout(&paths::data_dir());
    }
    let rc = match mode {
        "--version" => {
            println!("{}", paths::DAEMON_VERSION);
            0
        }
        "--stop" => daemon::stop(),
        "--status" => daemon::status(),
        "parse-rules" => parsecmd::parse_rules_cmd(&args[2..]),
        // r155 eBPF 后端已取消：probe 保留为无害兼容桩，如实报 removed
        "--ebpf-probe" => {
            println!("fail:removed:r155 eBPF backend removed, IP layer uses ipset/nft/iptables");
            1
        }
        "fetch" => fetch::fetch_cmd(&args[2..]),
        "probe" => fetch::probe_cmd(&args[2..]),
        "diag" => diag::diag_cmd(&args[2..]),
        "panel-data" => panel::panel_data_cmd(&args[2..]),
        "config-init" => panel::config_init_cmd(&args[2..]),
        "panel-slow-refresh" => panel::panel_slow_refresh_cmd(&args[2..]),
        "config-set" => panel::config_set_cmd(&args[2..]),
        "apps-refresh" => panel::apps_refresh_cmd(&args[2..]),
        "egress-mark" => fetch::egress_mark_cmd(),
        "app-labels-batch" => applabel::app_labels_batch_cmd(),
        "app-labels-warm" => applabel::app_labels_warm_cmd(),
        "app-label" => applabel::app_label_cmd(&args[2..]),
        // r122 第一批热路径（面板点击/轮询不再解析 adblock.sh）
        "set" => hot::set_cmd(&args[2..]),
        "allow" => hot::allow_cmd(&args[2..]),
        "temp-allow" => hot::temp_allow_cmd(&args[2..]),
        "list-begin" | "list-chunk" | "list-commit" => hot::list_cmd(mode, &args[2..]),
        "update-rules-bg" => hot::update_rules_bg_cmd(&args[2..]),
        "update-rules-state" => hot::update_rules_state_cmd(),
        "probe-sources-bg" => hot::probe_sources_bg_cmd(&args[2..]),
        "probe-sources-poll" => hot::probe_sources_poll_cmd(),
        // ipblk 本体（原 ipblk.sh 全量 Rust 化；内部不回调 adblock.sh/ipblk.sh）
        "iprev-ensure" | "iprev-tick" | "iprev-boot" | "iprev-status"
        | "iprev-sync" | "iprev-refresh" | "iprev-worker" | "iprev-guard"
        | "iprev-restore" | "iprev-off" | "iprev-flush" | "iprev-backend"
        | "iprev-diag" | "iprev-netcheck" | "ipblk-boot"
        | "ipblk-status-refresh" | "ipblk-ensure" | "ipblk-tick"
        | "ipblk-status" | "ipblk-sync" | "ipblk-refresh" | "ipblk-worker"
        | "ipblk-guard" | "ipblk-restore" | "ipblk-apply" | "ipblk-off"
        | "ipblk-flush" | "ipblk-backend" | "ipblk-diag" | "ipblk-netcheck"
        | "ipblk-app-sync" | "ipblk-quic-guard" | "mode-converge"
        | "netcheck" | "quic-residue-clean" => ipblk::dispatch(mode, &args[2..]),
        // r123 第二批守护周边 + 第三批入口：云端/看护/诊断/自检/备份全 Rust
        "update-rules" => cloud::update_rules_cmd(&args[2..]),
        "probe-sources" => cloud::probe_sources_cmd(),
        "cloud-watchdog" => cloud::cloud_watchdog_cmd(&args[2..]),
        "sources-progress" => cloud::sources_progress_cmd(),
        "watchdog" => watchdog::watchdog_cmd(&args[2..]),
        "ensure" => watchdog::ensure_cmd(),
        "ensure-all" => watchdog::ensure_all_cmd(),
        "start" => watchdog::start_cmd(),
        "stop" => watchdog::stop_cmd(),
        "apply-enabled" => watchdog::apply_enabled_cmd(),
        "force-stop" => watchdog::force_stop_cmd(),
        "restart" => watchdog::restart_cmd(false),
        "force-restart" => watchdog::restart_cmd(true),
        "daemon-shield" => watchdog::daemon_shield_cmd(),
        "daemon-shield-later" => watchdog::daemon_shield_later_cmd(),
        "minute-tick" => watchdog::minute_tick_cmd(),
        "self-check" => batch2::self_check_cmd(),
        "doctor" => batch2::doctor_cmd(),
        "diag-export" => batch2::diag_export_cmd(&args[2..]),
        "config-export" => batch2::config_export_cmd(),
        "config-import" => batch2::config_import_cmd(&args[2..]),
        "clear-cloud" => batch2::clear_cloud_cmd(),
        "clear-dns-cache" => batch2::clear_dns_cache_cmd(),
        "learnai-clear" => batch2::learnai_clear_cmd(),
        "clear-private-dns" => batch2::clear_private_dns_cmd(),
        "install" => install::install_cmd(&args[2..]),
        "customize-install" => install::customize_install_cmd(&args[2..]),
        "migrate" => install::migrate_cmd(),
        "temproot" => install::temproot_cmd(&args[2..]),
        "post-fs-data" => install::post_fs_data_cmd(),
        "uninstall" => install::uninstall_cmd(),
        "action" => install::action_cmd(),
        "soft-reboot" => install::soft_reboot_cmd(),
        // 入口收尾：daemon-run/emulated-soft-reboot 本体（entry.rs）
        "daemon-run" => entry::daemon_run_cmd(&args[2..]),
        "emulated-soft-reboot" => entry::emulated_soft_reboot_cmd(&args[2..]),
        "--ebpf-detach" => legacy_ebpf::detach_cmd(),
        // adblock.sh 剩余非 ipblk 命令（legacy.rs；iprev-*/ipblk-*/
        // mode-converge/netcheck 已迁 ipblk.rs，见上）
        "dot-precheck" | "doh-check" | "doh-watch" | "get-doh" | "status"
        | "status-fast" | "counts-rebuild" | "counts" | "top" | "recent"
        | "log" | "conn-log" | "get-userwhite" | "get-userblock"
        | "save-userwhite" | "save-userblock" | "get-sources"
        | "save-sources" | "sources-status" | "rules-verify"
        | "update-check" | "daemon-state" | "root-mode" | "dot-source"
        | "restart-verify" | "boot" | "top-apps" | "app-list" | "app-rule"
        | "night-tick" | "wifi-captive-tick" | "private-dns-auto-tick"
        | "get-observe" | "panel-probe" | "panel-doctor" | "panel-log-tail"
        | "panel-log" | "panel-timing" | "domain-check" | "ecom-guard"
        | "lists-ensure" | "status-slow-refresh"
        | "custom-sources-list" | "custom-sources-add" | "custom-sources-del" => {
            legacy::legacy_cmd(mode, &args[2..])
        }
        "--start" => daemon::run(),
        _ => {
            eprintln!("error: unknown command: {mode}");
            1
        }
    };
    std::process::exit(rc);
}
