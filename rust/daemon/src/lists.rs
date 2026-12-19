//! List hot-reload, port of Go list.go ListManager.reload: mtime+size
//! stamps, stable-read retry x3, vanished-file keeps previous set +
//! warn once, cloud shrink guard (2h accept), temp_allow re-read every
//! reload, batch load then single swap. The live set is an immutable
//! engine snapshot behind RwLock<Arc<Engine>>; packet paths clone the
//! Arc (no lock held while judging).
use crate::util::{stat_sig, FileSig};
use nora_adblock_engine::lists::{cloud_list_collapsed, parse_list_text, parse_temp_allow, parse_wildcard_text, ListOptions};
use nora_adblock_engine::Engine;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

pub const RELOAD_TRIGGER_FILE: &str = "run/reload.trigger";
const LIST_FILES: &[&str] = &[
    "blocklist.txt",
    "whitelist.txt",
    "user_blocklist.txt",
    "user_whitelist.txt",
    "safety_whitelist.txt",
    "doh_hosts.txt",
];
const WILD_FILES: &[&str] = &["block_wildcard.txt", "allow_wildcard.txt"];
const SMALL_LIST_FILES: &[&str] = &[
    "user_blocklist.txt",
    "user_whitelist.txt",
    "safety_whitelist.txt",
    "doh_hosts.txt",
];
const CLOUD_SHRINK_ACCEPT_AFTER_SECS: i64 = 2 * 3600;
/// r172 内置补充拦截: adblock.turtlecute.org 127 个 host 里云端
/// 黑名单唯一没覆盖的 7 个 (mistat 另含 india/rus 子域共 9 条) (云白名单反而放行 hicloud/mistat
/// 遥测)。判定阶梯同 user_block (r174 起单独计数, 不进我的名单): user 白/safety 仍可救回,
/// 云白名单压不过。只写具体遥测主机, 不整域 hicloud/xiaomi,
/// connectivitycheck.platform.hicloud.com 等探测/系统域不受影响。
const SUPPLEMENT_BLOCK: &[&str] = &[
    "data.mistat.xiaomi.com",
    "data.mistat.india.xiaomi.com",
    "data.mistat.rus.xiaomi.com",
    "metrics.data.hicloud.com",
    "metrics2.data.hicloud.com",
    "grs.hicloud.com",
    "logservice.hicloud.com",
    "logservice1.hicloud.com",
    "logbak.hicloud.com",
    // r175 红果小游戏广告 (以前能拦, 链半建/QUIC漏判时漏):
    // 云黑名单已有, 内置补充压云白名单, 判定口径同 user_block。
    // 来源 blacklist.merged 红果小游戏节, 不整域 zijieapi。
    "minigame3-normal-lf.zijieapi.com",
    "minigame5-normal-lf.zijieapi.com",
    "minigame3-normal-hl.zijieapi.com",
    "minigame5-normal-hl.zijieapi.com",
    "minigame3-normal-lq.zijieapi.com",
    "minigame5-normal-lq.zijieapi.com",
    "lf3-mgsdk-sign.dailygn.com",
    "lf26-mgsdk-sign.dailygn.com",
    "p9-mgsdk-sign.byteimg.com",
    "gms-api.bytedance.com",
];

struct ShrinkMark {
    stamp: FileSig,
    since_unix: i64,
}

pub struct ListManager {
    dir: PathBuf,
    engine: RwLock<Arc<Engine>>,
    state: Mutex<State>,
}

struct State {
    mods: HashMap<String, FileSig>,
    warned: HashSet<String>,
    shrink_since: HashMap<String, ShrinkMark>,
    /// r200: temp_allow 签名预检 (None=从未成功读过, 首轮必读);
    /// temp_next_expiry: 最近一条 temp_allow 到期时刻, 到期必
    /// 重读清缓存 (判定本身查 expiry, 但决策缓存靠 reload 清)。
    temp_sig: Option<FileSig>,
    temp_next_expiry: Option<i64>,
    /// r200: 内置补充首轮标志。补充已进 engine 快照后后续
    /// clone 自带, 不必每轮重加/因此克隆。
    supplement_done: bool,
}

impl ListManager {
    pub fn new(dir: &Path) -> Self {
        ListManager {
            dir: dir.to_path_buf(),
            engine: RwLock::new(Arc::new(Engine::new())),
            state: Mutex::new(State {
                mods: HashMap::new(),
                warned: HashSet::new(),
                shrink_since: HashMap::new(),
                temp_sig: None,
                temp_next_expiry: None,
                supplement_done: false,
            }),
        }
    }

    pub fn engine(&self) -> Arc<Engine> {
        self.engine.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn path(&self, name: &str) -> PathBuf {
        if matches!(
            name,
            "blocklist.txt" | "whitelist.txt" | "block_wildcard.txt" | "allow_wildcard.txt"
        ) {
            // r222: NORA_LIST_DIR 指向 lists/ 本身; 缺省 data/lists
            let ld = std::env::var("NORA_LIST_DIR").unwrap_or_default();
            let p = if ld.is_empty() {
                self.dir.join("lists").join(name)
            } else {
                Path::new(&ld).join(name)
            };
            if p.exists() {
                return p;
            }
        }
        crate::paths::data_path(&self.dir, name)
    }

    pub fn consume_reload_trigger(&self) -> bool {
        let p = self.path(RELOAD_TRIGGER_FILE);
        if !p.exists() {
            return false;
        }
        let _ = std::fs::remove_file(&p);
        true
    }

    pub fn reload_if_changed(&self) -> bool {
        self.reload(LIST_FILES, WILD_FILES, false)
    }

    pub fn reload_small_if_changed(&self, force: bool) -> bool {
        self.reload(SMALL_LIST_FILES, &[], force)
    }

    /// 返回 (是否变化, 可落盘签名, 最近到期)。读失败不落签名,
    /// 下轮重试 (旧语义: 读失败按空集, 恢复后自动读回)。
    fn reload_temp_allow(
        &self,
        next_engine: &mut Engine,
    ) -> (bool, Option<FileSig>, Option<i64>) {
        let p = self.path("temp_allow.tsv");
        let sig = stat_sig(&p);
        let now = crate::sys::now_unix();
        let (next, store_sig) = match std::fs::read(&p) {
            Ok(body) => (
                parse_temp_allow(&String::from_utf8_lossy(&body), now),
                Some(sig),
            ),
            Err(_) if !sig.exists => (Default::default(), Some(sig)),
            Err(_) => (Default::default(), None),
        };
        let next_expiry = next.values().copied().filter(|e| *e > now).min();
        if next.len() == next_engine.temp_allow.len()
            && next.iter().all(|(d, e)| next_engine.temp_allow.get(&**d) == Some(e))
        {
            return (false, store_sig, next_expiry);
        }
        next_engine.temp_allow = next;
        (true, store_sig, next_expiry)
    }

    fn reload(&self, names: &[&str], wild_names: &[&str], force: bool) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // r200 签名预检: 文件全未变直接返回, 不深克隆 Engine
        // (旧版 fast_tick 每 2s 克隆 15 万条名单, 最大耗电点)。
        // temp_allow 同预检 (签名变或最近一条到期才重读);
        // supplement 首轮标志兜底 (未加过必走全程)。
        // 缺失文件 warn-once 在预检里照常发, 不因早退丢警告。
        if !force && state.supplement_done {
            let now = crate::sys::now_unix();
            let temp_due = match state.temp_sig {
                None => true,
                Some(sig) => {
                    !sig.equal(&stat_sig(&self.path("temp_allow.tsv")))
                        || state.temp_next_expiry.is_some_and(|e| now >= e)
                }
            };
            let mut any_changed = temp_due;
            for name in names.iter().chain(wild_names.iter()) {
                let sig = stat_sig(&self.path(name));
                if !sig.exists {
                    if state.mods.contains_key(*name)
                        && state.warned.insert(format!("{name}:missing"))
                    {
                        crate::log::log_msg(format!(
                            "warning: list file {name} disappeared; keeping previous entries until it returns"
                        ));
                    }
                    continue;
                }
                state.warned.remove(&format!("{name}:missing"));
                match state.mods.get(*name) {
                    Some(prev) if prev.equal(&sig) => {}
                    _ => any_changed = true,
                }
            }
            if !any_changed {
                return false;
            }
        }
        // Work on a clone of the current snapshot; swap at the end.
        let mut next: Engine = (*self.engine()).clone();
        let mut supplement_added = false;
        for d in SUPPLEMENT_BLOCK {
            supplement_added |= next.supplement_block.add(d);
        }
        state.supplement_done = true;
        let (temp_changed, temp_sig, temp_expiry) = self.reload_temp_allow(&mut next);
        if temp_sig.is_some() {
            state.temp_sig = temp_sig;
        }
        state.temp_next_expiry = temp_expiry;

        struct Pending {
            name: String,
            stamp: FileSig,
            apply: Box<dyn FnOnce(&mut Engine)>,
            old_n: usize,
            new_n: usize,
        }
        let mut pend: Vec<Pending> = Vec::new();
        let mut warn_once = |state: &mut State, key: String, msg: String| {
            if state.warned.insert(key) {
                crate::log::log_msg(msg);
            }
        };

        let consider = |name: &str,
                        wild: bool,
                        next: &Engine,
                        state: &mut State,
                        pend: &mut Vec<Pending>,
                        warn_once: &mut dyn FnMut(&mut State, String, String)| {
            let p = self.path(name);
            let sig = stat_sig(&p);
            if !sig.exists {
                if state.mods.contains_key(name) {
                    warn_once(
                        state,
                        format!("{name}:missing"),
                        format!(
                            "warning: list file {name} disappeared; keeping previous entries until it returns"
                        ),
                    );
                }
                return;
            }
            state.warned.remove(&format!("{name}:missing"));
            if !force {
                if let Some(prev) = state.mods.get(name) {
                    if prev.equal(&sig) {
                        return;
                    }
                }
            }
            let mut stamp = sig;
            for attempt in 0.. {
                let body = match std::fs::read(&p) {
                    Ok(b) => b,
                    Err(e) => {
                        warn_once(
                            state,
                            format!("{name}:load"),
                            format!(
                                "warning: loading list file {name} failed ({}); keeping previous entries",
                                go_io_err(&p, &e)
                            ),
                        );
                        return;
                    }
                };
                let after = stat_sig(&p);
                if after.exists && after.equal(&stamp) {
                    let text = String::from_utf8_lossy(&body).into_owned();
                    let (apply, new_n): (Box<dyn FnOnce(&mut Engine)>, usize) = if wild {
                        let guard = name == "block_wildcard.txt";
                        let (ws, imp_ws) = parse_wildcard_text(&text, guard);
                        let n = ws.len() + imp_ws.len();
                        if guard {
                            (
                                Box::new(move |e: &mut Engine| {
                                    e.block_wild = ws;
                                    e.block_important_wild = imp_ws;
                                }),
                                n,
                            )
                        } else {
                            (
                                Box::new(move |e: &mut Engine| {
                                    e.white_wild = ws;
                                    e.white_important_wild = imp_ws;
                                }),
                                n,
                            )
                        }
                    } else if name == "safety_whitelist.txt" {
                        let parsed = parse_list_text(
                            &text,
                            ListOptions {
                                drop_protected_bare: false,
                                drop_shared_bare: false,
                                collect_wild: true,
                            },
                        );
                        let n = parsed.set.len() + parsed.wild.len();
                        (
                            Box::new(move |e: &mut Engine| {
                                e.safety_white = parsed.set;
                                e.safety_wild = parsed.wild;
                            }),
                            n,
                        )
                    } else if name == "blocklist.txt" || name == "whitelist.txt" {
                        let is_block = name == "blocklist.txt";
                        let parsed = parse_list_text(
                            &text,
                            ListOptions {
                                drop_protected_bare: is_block,
                                drop_shared_bare: true,
                                collect_wild: false,
                            },
                        );
                        let n = parsed.set.len() + parsed.important.len();
                        if is_block {
                            (
                                Box::new(move |e: &mut Engine| {
                                    e.block = parsed.set;
                                    e.block_important = parsed.important;
                                }),
                                n,
                            )
                        } else {
                            (
                                Box::new(move |e: &mut Engine| {
                                    e.white = parsed.set;
                                    e.white_important = parsed.important;
                                }),
                                n,
                            )
                        }
                    } else {
                        let parsed = parse_list_text(&text, ListOptions::default());
                        let n = parsed.set.len();
                        let name_owned = name.to_string();
                        (
                            Box::new(move |e: &mut Engine| match name_owned.as_str() {
                                "user_blocklist.txt" => e.user_block = parsed.set,
                                "user_whitelist.txt" => e.user_white = parsed.set,
                                "doh_hosts.txt" => e.doh_hosts = parsed.set,
                                _ => {}
                            }),
                            n,
                        )
                    };
                    let old_n = cloud_old_count(next, name);
                    pend.push(Pending {
                        name: name.to_string(),
                        stamp,
                        apply,
                        old_n,
                        new_n,
                    });
                    return;
                }
                if attempt >= 2 {
                    warn_once(
                        state,
                        format!("{name}:unstable"),
                        format!(
                            "warning: list file {name} kept changing during load; keeping previous entries"
                        ),
                    );
                    return;
                }
                if !after.exists {
                    return;
                }
                stamp = after;
            }
        };

        for name in names {
            consider(name, false, &next, &mut state, &mut pend, &mut warn_once);
        }
        for name in wild_names {
            consider(name, true, &next, &mut state, &mut pend, &mut warn_once);
        }
        if pend.is_empty() {
            if temp_changed || supplement_added {
                *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            }
            return temp_changed || supplement_added;
        }
        // Shrink guard.
        let now = crate::sys::now_unix();
        let mut kept: Vec<Pending> = Vec::new();
        for pd in pend {
            if !cloud_list_collapsed(&pd.name, pd.old_n, pd.new_n) {
                state.shrink_since.remove(&pd.name);
                kept.push(pd);
                continue;
            }
            let mark = state
                .shrink_since
                .entry(pd.name.clone())
                .or_insert(ShrinkMark { stamp: pd.stamp, since_unix: now });
            if !mark.stamp.equal(&pd.stamp) {
                *mark = ShrinkMark { stamp: pd.stamp, since_unix: now };
            }
            if now - mark.since_unix >= CLOUD_SHRINK_ACCEPT_AFTER_SECS {
                crate::logf!(
                    "warning: list file {} stayed collapsed ({} -> {} entries) for 2h0m0s; accepting it as the new list",
                    pd.name, pd.old_n, pd.new_n
                );
                state.shrink_since.remove(&pd.name);
                kept.push(pd);
                continue;
            }
            warn_once(
                &mut state,
                format!("{}:shrink", pd.name),
                format!(
                    "warning: list file {} collapsed ({} -> {} entries); keeping previous entries until a plausible list returns",
                    pd.name, pd.old_n, pd.new_n
                ),
            );
        }
        if kept.is_empty() {
            if temp_changed || supplement_added {
                *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            }
            return temp_changed || supplement_added;
        }
        for pd in kept {
            (pd.apply)(&mut next);
            state.mods.insert(pd.name.clone(), pd.stamp);
            state.warned.remove(&format!("{}:load", pd.name));
            state.warned.remove(&format!("{}:unstable", pd.name));
        }
        for d in SUPPLEMENT_BLOCK {
            next.supplement_block.add(d);
        }
        drop(state);
        *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        true
    }

    pub fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let c = self.engine().counts();
        (c.block, c.white, c.user_block, c.user_white, c.safety)
    }
    pub fn safety_wild_count(&self) -> usize {
        self.engine().safety_wild.len()
    }
    pub fn wild_counts(&self) -> (usize, usize) {
        let c = self.engine().counts();
        (c.wild_block, c.wild_allow)
    }
    pub fn doh_counts(&self) -> usize {
        self.engine().counts().doh
    }

    pub fn write_counts(&self, dir: &Path) {
        let c = self.engine().counts();
        let body = format!(
            "block={}\nallow={}\nuser_block={}\nuser_white={}\nsupplement={}\nsafety={}\nwild_block={}\nwild_allow={}\ndoh={}\nupdated={}\n",
            c.block,
            c.white,
            c.user_block,
            c.user_white,
            c.supplement,
            c.safety,
            c.wild_block,
            c.wild_allow,
            c.doh,
            crate::sys::now_unix()
        );
        let _ = crate::util::write_file_atomic(&dir.join("run/counts.env"), body.as_bytes());
    }
}

fn cloud_old_count(e: &Engine, name: &str) -> usize {
    match name {
        "blocklist.txt" => e.block.len() + e.block_important.len(),
        "whitelist.txt" => e.white.len() + e.white_important.len(),
        "block_wildcard.txt" => e.block_wild.len() + e.block_important_wild.len(),
        "allow_wildcard.txt" => e.white_wild.len() + e.white_important_wild.len(),
        _ => 0,
    }
}

/// Go os error rendering: "open <path>: <errno string>".
pub fn go_io_err(path: &Path, e: &std::io::Error) -> String {
    format!("open {}: {}", path.display(), crate::sys::err_str(e))
}
