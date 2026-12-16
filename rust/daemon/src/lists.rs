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

pub const RELOAD_TRIGGER_FILE: &str = "reload.trigger";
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
            let ld = std::env::var("NORA_LIST_DIR").unwrap_or_default();
            let ld = if ld.is_empty() {
                "/data/adb/modules/nora_adblock/data".to_string()
            } else {
                ld
            };
            let p = Path::new(&ld).join(name);
            if p.exists() {
                return p;
            }
        }
        self.dir.join(name)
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

    fn reload_temp_allow(&self, next_engine: &mut Engine) -> bool {
        let p = self.path("temp_allow.tsv");
        let now = crate::sys::now_unix();
        let next = match std::fs::read(&p) {
            Ok(body) => parse_temp_allow(&String::from_utf8_lossy(&body), now),
            Err(_) => Default::default(),
        };
        if next.len() == next_engine.temp_allow.len()
            && next.iter().all(|(d, e)| next_engine.temp_allow.get(&**d) == Some(e))
        {
            return false;
        }
        next_engine.temp_allow = next;
        true
    }

    fn reload(&self, names: &[&str], wild_names: &[&str], force: bool) -> bool {
        // Work on a clone of the current snapshot; swap at the end.
        let mut next: Engine = (*self.engine()).clone();
        let temp_changed = self.reload_temp_allow(&mut next);

        struct Pending {
            name: String,
            stamp: FileSig,
            apply: Box<dyn FnOnce(&mut Engine)>,
            old_n: usize,
            new_n: usize,
        }
        let mut pend: Vec<Pending> = Vec::new();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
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
            if temp_changed {
                *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            }
            return temp_changed;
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
            if temp_changed {
                *self.engine.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
            }
            return temp_changed;
        }
        for pd in kept {
            (pd.apply)(&mut next);
            state.mods.insert(pd.name.clone(), pd.stamp);
            state.warned.remove(&format!("{}:load", pd.name));
            state.warned.remove(&format!("{}:unstable", pd.name));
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
            "block={}\nallow={}\nuser_block={}\nuser_white={}\nsafety={}\nwild_block={}\nwild_allow={}\ndoh={}\nupdated={}\n",
            c.block,
            c.white,
            c.user_block,
            c.user_white,
            c.safety,
            c.wild_block,
            c.wild_allow,
            c.doh,
            crate::sys::now_unix()
        );
        let _ = crate::util::write_file_atomic(&dir.join("counts.env"), body.as_bytes());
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
