//! Data/list directory resolution (Go dataDir + list.go cloud dir).
//!
//! r222 data 布局合并: data/ 顶层只剩必需文件 + 三个子目录。
//! - 顶层: config, learnai.tsv, ipcache.tsv, ipverdict_learn.tsv,
//!   app_rules.tsv, temp_allow.tsv (必需永不丢)
//! - lists/: 全部名单 (云名单/用户名单/订阅源/doh/captive/app_allow)
//! - run/: 全部状态/缓存/戳/锁/pid/进度/触发/env/meta/统计
//! - log/: 全部 *.log* 与 daemon.stderr
//! 分类唯一口径在本文件 (sub_for/rel/data_path); 各引用点写
//! join("lists/blocklist.txt") 这类相对路径, 与本表保持一致。
use std::path::{Path, PathBuf};

pub const DAEMON_VERSION: &str = "1.6.0";
pub const DEFAULT_DATA_DIR: &str = "/data/adb/modules/nora_adblock/data";

/// data 顶层必需文件 (不进子目录)。
pub const TOP_FILES: [&str; 6] = [
    "config",
    "learnai.tsv",
    "ipcache.tsv",
    "ipverdict_learn.tsv",
    "app_rules.tsv",
    "temp_allow.tsv",
];

/// lists/ 名单文件。
pub const LIST_FILES: [&str; 13] = [
    "blocklist.txt",
    "whitelist.txt",
    "allow_wildcard.txt",
    "block_wildcard.txt",
    "safety_whitelist.txt",
    "user_blocklist.txt",
    "user_whitelist.txt",
    "rule_sources.txt",
    "custom_sources.txt",
    "doh_hosts.txt",
    "doh_nets.txt",
    "captive_ips.txt",
    "app_allow_domains.txt",
];

pub const SUBDIRS: [&str; 3] = ["lists", "run", "log"];

/// 裸文件名 -> 子目录 (None=顶层)。log 判定: 含 ".log" 或
/// daemon.stderr* / *.stderr; 名单表命中 lists; 其余一律 run
/// (状态/缓存/锁/pid/进度/中间件/备份/未知残留都收进 run,
/// 顶层不再散落)。已带子目录前缀的名字按首段判定。
pub fn sub_for(name: &str) -> Option<&'static str> {
    let base = name.rsplit('/').next().unwrap_or(name);
    if TOP_FILES.contains(&base) {
        return None;
    }
    if LIST_FILES.contains(&base) {
        return Some("lists");
    }
    if base.contains(".log") || base.starts_with("daemon.stderr") || base.ends_with(".stderr") {
        return Some("log");
    }
    Some("run")
}

/// 裸文件名 -> data 内相对路径 ("lists/blocklist.txt" 等)。
pub fn rel(name: &str) -> String {
    if name.starts_with("lists/") || name.starts_with("run/") || name.starts_with("log/") {
        return name.to_string();
    }
    match sub_for(name) {
        Some(sub) => format!("{sub}/{name}"),
        None => name.to_string(),
    }
}

/// data 目录 + 裸文件名 -> 新布局全路径。
pub fn data_path(data: &Path, name: &str) -> PathBuf {
    data.join(rel(name))
}

/// 旧布局 (顶层) 或新布局任一存在的文件路径: 新优先。
/// 安装保留/抢救读旧数据时用, 不动旧目录。
pub fn existing_data_path(data: &Path, name: &str) -> PathBuf {
    let new = data_path(data, name);
    if new.exists() {
        return new;
    }
    let old = data.join(name);
    if old.exists() {
        return old;
    }
    new
}

/// 建 data + lists/run/log (幂等)。所有入口/写点前确保。
pub fn ensure_layout(data: &Path) {
    let _ = std::fs::create_dir_all(data);
    for sub in SUBDIRS {
        let _ = std::fs::create_dir_all(data.join(sub));
    }
}

/// 写文件前确保父目录存在 (统一入口, 各直写点共用)。
pub fn ensure_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
}

fn mtime_secs(p: &Path) -> i64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 名单合并: 目标行序为准, 旧文件独有行按序追加 (用户名单/
/// 自定义源不丢)。返回是否落盘。
fn merge_list_lines(dst: &Path, src: &Path) -> bool {
    let Ok(dst_body) = std::fs::read_to_string(dst) else {
        return false;
    };
    let Ok(src_body) = std::fs::read_to_string(src) else {
        return false;
    };
    let mut seen: std::collections::HashSet<String> = dst_body
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let mut extra: Vec<&str> = Vec::new();
    for line in src_body.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if seen.insert(t.to_string()) {
            extra.push(line);
        }
    }
    if extra.is_empty() {
        return true;
    }
    let mut out = dst_body;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for line in extra {
        out.push_str(line);
        out.push('\n');
    }
    crate::util::write_file_atomic(dst, out.as_bytes()).is_ok()
}

/// r222 升级迁移: 旧顶层文件搬进 lists/run/log。幂等, 顶层
/// 只剩必需 6 文件 + 3 子目录时零动作。策略:
/// - 目标不存在: 直接 rename (锁目录整目录搬, holder 语义不变);
///   rename 失败退 copy+删。
/// - 目标已存在: 名单类行合并去重 (旧独有行追加, 不丢用户行);
///   日志类旧文件改名 log/<name>.pre-r222[.N] 保留不覆盖;
///   run 状态类留 mtime 新的一份, 旧的删; 锁目录旧的直接删
///   (新位置已有锁为准)。
/// - old_data/tmp/stage 旧 staging 目录直接删 (无用类)。
/// 返回搬动/处理个数。配置/名单/用户名单/按应用/AI 学习/
/// IP 学习/统计永不丢 (顶层必需不动, 名单合并, 统计进 run)。
pub fn migrate_layout(data: &Path) -> usize {
    if !data.is_dir() {
        return 0;
    }
    ensure_layout(data);
    let mut n = 0usize;
    let Ok(rd) = std::fs::read_dir(data) else {
        return 0;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if TOP_FILES.contains(&name.as_str()) || SUBDIRS.contains(&name.as_str()) {
            continue;
        }
        let src = e.path();
        if src.is_dir() && matches!(name.as_str(), "old_data" | "tmp" | "stage") {
            if std::fs::remove_dir_all(&src).is_ok() {
                n += 1;
            }
            continue;
        }
        let Some(sub) = sub_for(&name) else {
            continue;
        };
        let dst = data.join(sub).join(&name);
        if !dst.exists() {
            let ok = std::fs::rename(&src, &dst).is_ok()
                || (src.is_file()
                    && std::fs::copy(&src, &dst).is_ok()
                    && std::fs::remove_file(&src).is_ok());
            if ok {
                n += 1;
            }
            continue;
        }
        // 目标已存在
        match sub {
            "lists" => {
                if merge_list_lines(&dst, &src) && std::fs::remove_file(&src).is_ok() {
                    n += 1;
                }
            }
            "log" => {
                // 旧日志不覆盖新日志: 改名保留
                let mut cand = data.join("log").join(format!("{name}.pre-r222"));
                let mut i = 1;
                while cand.exists() {
                    cand = data.join("log").join(format!("{name}.pre-r222.{i}"));
                    i += 1;
                }
                if std::fs::rename(&src, &cand).is_ok()
                    || (std::fs::copy(&src, &cand).is_ok()
                        && std::fs::remove_file(&src).is_ok())
                {
                    n += 1;
                }
            }
            _ => {
                // run: 留新删旧 (锁目录/目录类旧的直接删)
                if src.is_dir() {
                    if std::fs::remove_dir_all(&src).is_ok() {
                        n += 1;
                    }
                } else if mtime_secs(&src) > mtime_secs(&dst) {
                    let _ = std::fs::remove_file(&dst);
                    if std::fs::rename(&src, &dst).is_ok()
                        || (std::fs::copy(&src, &dst).is_ok()
                            && std::fs::remove_file(&src).is_ok())
                    {
                        n += 1;
                    }
                } else if std::fs::remove_file(&src).is_ok() {
                    n += 1;
                }
            }
        }
    }
    n
}

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("NORA_ADBLOCK_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    if let Ok(d) = std::env::var("NORA_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    PathBuf::from(DEFAULT_DATA_DIR)
}

/// 名单目录: NORA_LIST_DIR 覆盖 (r222 起指向 data/lists 本身),
/// 否则 data_dir()/lists。
pub fn list_dir() -> PathBuf {
    if let Ok(d) = std::env::var("NORA_LIST_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    data_dir().join("lists")
}

pub fn module_prop_path() -> PathBuf {
    if let Ok(p) = std::env::var("NORA_ADBLOCK_MODULE_PROP") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from("/data/adb/modules/nora_adblock/module.prop")
}

pub fn module_version() -> String {
    let Ok(b) = std::fs::read(module_prop_path()) else {
        return String::new();
    };
    for line in String::from_utf8_lossy(&b).lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("version=") {
            return v.trim().to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nora-paths-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn r222_classify() {
        for f in TOP_FILES {
            assert_eq!(sub_for(f), None, "{f}");
            assert_eq!(rel(f), f);
        }
        for f in LIST_FILES {
            assert_eq!(sub_for(f), Some("lists"), "{f}");
        }
        for f in [
            "daemon.log",
            "daemon.log.1",
            "blocked.log",
            "ipblk.log",
            "panel.log",
            "install.log",
            "migrate.log",
            "config.merge.log",
            "doh_watch.log",
            "update-rules.log",
            "daemon.crash.log",
            "daemon.stderr",
            ".auto-soft-reboot.log",
        ] {
            assert_eq!(sub_for(f), Some("log"), "{f}");
        }
        for f in [
            "blocked_stats",
            "hour_stats.tsv",
            "block_observe.tsv",
            "learnai.stats",
            "app_domains.tsv",
            "app_labels.tsv",
            "app_allow_sync.tsv",
            "ipblock.list",
            "rules.meta",
            "rules.env",
            "counts.env",
            "cloud_status.txt",
            "cloud_progress_block.txt",
            "boxproxy.state",
            "root_mode.state",
            "ipblock.state",
            "rules_sync.state",
            "proc_cleanup.state",
            "file_cleanup.state",
            "daemon.pid",
            "daemon.lock",
            "config.lock",
            ".installed-vc",
            ".ksu_runtime",
            ".maintain-stop",
            "config.bak",
        ] {
            assert_eq!(sub_for(f), Some("run"), "{f}");
        }
    }

    #[test]
    fn r222_migrate_layout() {
        let d = tmpdir("mig");
        // 旧顶层一堆 + 必需 + 已有新名单 (合并) + 已有新日志 (改名保留)
        for (name, body) in [
            ("config", "ENABLED=1\n"),
            ("learnai.tsv", "a\t1\n"),
            ("ipcache.tsv", "1.2.3.4\n"),
            ("blocklist.txt", "old.example.com\nshared.example.com\n"),
            ("user_whitelist.txt", "mine.example.com\n"),
            ("daemon.log", "old log\n"),
            ("blocked.log", "b\n"),
            ("daemon.stderr", "err\n"),
            ("blocked_stats", "total=9\n"),
            ("cloud_status.txt", "status=ok\n"),
            (".installed-vc", "382\n"),
            ("daemon.pid", "123\n"),
        ] {
            std::fs::write(d.join(name), body).unwrap();
        }
        std::fs::create_dir_all(d.join(".cloud_update.lock")).unwrap();
        std::fs::write(d.join(".cloud_update.lock/holder"), "1 2 t\n").unwrap();
        std::fs::create_dir_all(d.join("old_data")).unwrap();
        std::fs::write(d.join("old_data/x"), "x").unwrap();
        ensure_layout(&d);
        std::fs::write(d.join("lists/blocklist.txt"), "shared.example.com\nnew.example.com\n")
            .unwrap();
        std::fs::write(d.join("log/daemon.log"), "new log\n").unwrap();

        let n = migrate_layout(&d);
        assert!(n >= 10, "moved={n}");
        // 顶层只剩必需 + 三目录
        let mut top: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        top.sort();
        assert_eq!(
            top,
            vec![
                "config",
                "ipcache.tsv",
                "learnai.tsv",
                "lists",
                "log",
                "run"
            ]
        );
        // 名单合并: 新行序 + 旧独有行追加, 不丢
        let bl = std::fs::read_to_string(d.join("lists/blocklist.txt")).unwrap();
        assert!(bl.contains("new.example.com") && bl.contains("old.example.com"), "{bl}");
        assert_eq!(
            std::fs::read_to_string(d.join("lists/user_whitelist.txt")).unwrap(),
            "mine.example.com\n"
        );
        // 日志: 新的不覆盖, 旧的改名保留
        assert_eq!(
            std::fs::read_to_string(d.join("log/daemon.log")).unwrap(),
            "new log\n"
        );
        assert_eq!(
            std::fs::read_to_string(d.join("log/daemon.log.pre-r222")).unwrap(),
            "old log\n"
        );
        assert!(d.join("log/blocked.log").is_file());
        assert!(d.join("log/daemon.stderr").is_file());
        // run: 统计/状态/pid/锁目录
        assert_eq!(
            std::fs::read_to_string(d.join("run/blocked_stats")).unwrap(),
            "total=9\n"
        );
        assert!(d.join("run/cloud_status.txt").is_file());
        assert!(d.join("run/.installed-vc").is_file());
        assert!(d.join("run/daemon.pid").is_file());
        assert!(d.join("run/.cloud_update.lock/holder").is_file());
        // 幂等: 第二遍零动作
        assert_eq!(migrate_layout(&d), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
