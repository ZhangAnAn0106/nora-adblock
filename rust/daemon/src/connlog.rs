//! connLogger port (1.3.4 N4): ring of newest decisions, conn.log
//! persisted from slow tick, pruned to keep seconds.
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Clone)]
struct ConnEntry {
    ts: i64,
    uid: u32,
    dst: String,
    sni: String,
    verdict: &'static str,
    queue: u16,
}

struct Inner {
    enabled: bool,
    keep_sec: i64,
    max: usize,
    entries: VecDeque<ConnEntry>,
    dirty: bool,
    gen: u64,
}

pub struct ConnLogger {
    mu: Mutex<Inner>,
    pub enabled_fast: AtomicBool,
    persist_mu: Mutex<()>,
}

impl ConnLogger {
    pub fn new(enabled: bool, keep_sec: i32, max: i32) -> Self {
        ConnLogger {
            mu: Mutex::new(Inner {
                enabled,
                keep_sec: if keep_sec <= 0 { 3600 } else { keep_sec as i64 },
                max: if max <= 0 { 200 } else { max as usize },
                entries: VecDeque::new(),
                dirty: false,
                gen: 0,
            }),
            enabled_fast: AtomicBool::new(enabled),
            persist_mu: Mutex::new(()),
        }
    }

    pub fn set(&self, enabled: bool, keep_sec: i32, max: i32) {
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        g.enabled = enabled;
        self.enabled_fast.store(enabled, Ordering::Relaxed);
        if keep_sec > 0 {
            g.keep_sec = keep_sec as i64;
        }
        if max > 0 {
            g.max = max as usize;
            while g.entries.len() > g.max {
                g.entries.pop_front();
            }
        }
    }

    pub fn log(&self, uid: u32, dst: &str, port: u16, sni: &str, verdict: &'static str, queue: u16) {
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        if !g.enabled {
            return;
        }
        let sni = if sni.len() > 100 { let mut end = 100; while !sni.is_char_boundary(end) { end -= 1; } &sni[..end] } else { sni };
        g.entries.push_back(ConnEntry {
            ts: crate::sys::now_unix(),
            uid,
            dst: format!("{dst}:{port}"),
            sni: sni.to_string(),
            verdict,
            queue,
        });
        while g.entries.len() > g.max {
            g.entries.pop_front();
        }
        g.dirty = true;
        g.gen += 1;
    }

    pub fn persist(&self, dir: &Path) {
        let _pg = self.persist_mu.lock().unwrap_or_else(|e| e.into_inner());
        let (gen, entries) = {
            let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if !g.enabled || !g.dirty {
                return;
            }
            let cutoff = crate::sys::now_unix() - g.keep_sec;
            g.entries.retain(|e| e.ts >= cutoff);
            (g.gen, g.entries.iter().cloned().collect::<Vec<_>>())
        };
        let mut sb = String::new();
        for e in &entries {
            sb.push_str(&format!(
                "{} uid={} dst={} sni={} verdict={} queue={}\n",
                crate::tz::format_local(e.ts),
                e.uid,
                e.dst,
                e.sni,
                e.verdict,
                e.queue
            ));
        }
        if crate::util::write_file_atomic(&dir.join("log/conn.log"), sb.as_bytes()).is_err() {
            return;
        }
        let mut g = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        if g.gen == gen {
            g.dirty = false;
        }
    }
}
